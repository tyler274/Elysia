//! Unified Elysia kernel global heap backed by `ElyMalloc` (`elymalloc-core`,
//! `features = ["kernel"]`) with always-on `MI_SECURE` mitigations.
//!
//! Architecture:
//! - [`ElysiaKernelVmm`] implements [`elymalloc_core::platform::kernel::KernelVmm`]
//!   over Elysia's buddy physical frame allocator (`PAGE_ALLOC`) mapped linearly at
//!   `ArchImpl::PAGE_OFFSET` (supporting naturally aligned 4 KiB .. 8 MiB slices
//!   with panic-free OOM returning `null_mut()`).
//! - Per-CPU TLS slots route directly to `IA32_GS_BASE` on `x86_64` and
//!   `TPIDR_EL1` on `aarch64`, giving each CPU its own `Theap` (`tid = cpu_id + 1`)
//!   with lock-free atomic `thread_free` for cross-CPU remote frees.
//! - IRQ save/restore hooks wrap every allocator metadata spinlock via
//!   `ArchImpl::disable_interrupts` / `ArchImpl::restore_interrupt_state`.

use core::{ffi::c_void, fmt, ptr};

use elymalloc_core::{
    ElyMalloc,
    platform::kernel::{
        KERNEL_PAGE_SIZE, KernelHooks, KernelVmm, MAX_KERNEL_TLS_KEYS, install_hooks,
    },
};
use elysia_lib::{
    CpuOps,
    memory::{
        PAGE_SIZE,
        address::PA,
        allocators::{phys::MAX_ORDER, vmm_health::VmmHealthCounters},
        region::PhysMemoryRegion,
    },
};

use crate::{
    arch::{Arch, ArchImpl},
    drivers::timer::{SYS_TIMER, uptime},
    memory::{PAGE_ALLOC, PageOffsetTranslator},
};

const _: () = {
    assert!(PAGE_SIZE == KERNEL_PAGE_SIZE);
    assert!(ArchImpl::PAGE_OFFSET >= 0xFFFF_0000_0000_0000);
    assert!(ArchImpl::PAGE_OFFSET & (PAGE_SIZE - 1) == 0);
};

/// Elysia kernel global allocator powered by `ElyMalloc` (`MI_SECURE`).
#[global_allocator]
static K_HEAP: ElyMalloc = ElyMalloc;

static VMM_COUNTERS: VmmHealthCounters = VmmHealthCounters::new();

/// Panic-safe telemetry snapshot for `ElyMalloc` (`MI_SECURE`) and Elysia's buddy allocator.
#[derive(Clone, Copy, Debug)]
pub struct HeapHealthSnapshot {
    pub alloc_calls: u64,
    pub free_calls: u64,
    pub pages_allocated: u64,
    pub pages_freed: u64,
    pub live_pages: u64,
    pub oom_count: u64,
    pub order_reject_count: u64,
    pub max_rejected_bytes: u64,
    pub corruption_events: u64,
    pub buddy_total_pages: usize,
    pub buddy_free_pages: usize,
    pub mi_secure: bool,
    pub quarantine_cap_bytes: usize,
    pub zero_on_free: bool,
}

/// Captures a lock-free telemetry snapshot of `ElyMalloc` VMM backing and buddy health.
pub fn health_snapshot() -> HeapHealthSnapshot {
    let c = VMM_COUNTERS.snapshot();
    let (buddy_total_pages, buddy_free_pages) = PAGE_ALLOC
        .get()
        .map_or((0, 0), |a| (a.total_pages(), a.free_pages()));

    // ElyMalloc exposes policy, not live TLS ring occupancy. Resolve the private
    // extension indices by name so a reordered option table cannot misreport them.
    use elymalloc_core::options;
    let option = |name| {
        options::NAMES
            .iter()
            .position(|&key| key == name)
            .map(|i| i as i32)
    };
    HeapHealthSnapshot {
        quarantine_cap_bytes: option("quarantine").map_or(0, options::get_size),
        zero_on_free: option("zero_on_free").is_some_and(options::is_enabled),
        alloc_calls: c.alloc_calls,
        free_calls: c.free_calls,
        pages_allocated: c.pages_allocated,
        pages_freed: c.pages_freed,
        live_pages: c.live_pages,
        oom_count: c.oom_count,
        order_reject_count: c.order_reject_count,
        max_rejected_bytes: c.max_rejected_bytes,
        corruption_events: c.corruption_events,
        buddy_total_pages,
        buddy_free_pages,
        mi_secure: true,
    }
}

/// Formats a compact, zero-allocation heap health report suitable for panic dumps or `/proc/kdebug`.
pub fn format_health_report(w: &mut impl fmt::Write) -> fmt::Result {
    let s = health_snapshot();
    writeln!(
        w,
        "elymalloc: mi_secure={} vmm_allocs={} vmm_frees={} live_pages={} (alloc={} free={}) oom={} order_rejects={} max_rejected_bytes={} corruptions={}",
        s.mi_secure,
        s.alloc_calls,
        s.free_calls,
        s.live_pages,
        s.pages_allocated,
        s.pages_freed,
        s.oom_count,
        s.order_reject_count,
        s.max_rejected_bytes,
        s.corruption_events,
    )?;
    writeln!(
        w,
        "slab_quarantine: enabled={} per_cpu_cap_bytes={} zero_on_free={}",
        s.quarantine_cap_bytes != 0,
        s.quarantine_cap_bytes,
        s.zero_on_free,
    )?;
    writeln!(
        w,
        "buddy: total_pages={} free_pages={} used_pages={}",
        s.buddy_total_pages,
        s.buddy_free_pages,
        s.buddy_total_pages.saturating_sub(s.buddy_free_pages),
    )?;
    crate::memory::kva::format_kva_report(w)
}

/// Zero-sized Elysia VMM/PMM/SMP adapter for `elymalloc-core`'s kernel backend.
struct ElysiaKernelVmm;

// SAFETY:
// - `alloc_pages` allocates naturally aligned `2^order * PAGE_SIZE` buddy frames
//   (guaranteeing `>= size` and `align`-alignment inside `[PAGE_OFFSET, PAGE_OFFSET + 2^47)`),
//   zero-initializes them, and returns `null_mut()` on OOM without panicking.
// - `free_pages` reconstructs the leaked `PageAllocation` and returns it to `PAGE_ALLOC`.
// - `cpu_id`, `irq_save`, and `irq_restore` delegate to `ArchImpl`'s `CpuOps`.
unsafe impl KernelVmm for ElysiaKernelVmm {
    const VA_BASE: usize = ArchImpl::PAGE_OFFSET;
    const VA_BITS: usize = 47;

    #[inline]
    fn page_size() -> usize {
        PAGE_SIZE
    }

    unsafe fn alloc_pages(size: usize, align: usize, _prot: i32) -> *mut u8 {
        if size == 0 || align == 0 || !align.is_power_of_two() {
            return ptr::null_mut();
        }

        let Some(page_alloc) = PAGE_ALLOC.get() else {
            return ptr::null_mut();
        };

        let needed = size.max(align);
        let pages = needed.div_ceil(PAGE_SIZE);
        let order = pages.next_power_of_two().trailing_zeros() as usize;
        if order > MAX_ORDER {
            VMM_COUNTERS.record_order_reject(needed as u64);
            return ptr::null_mut();
        }

        let Ok(allocation) = page_alloc.alloc_frames(order as u8) else {
            VMM_COUNTERS.record_oom();
            return ptr::null_mut();
        };
        let region = allocation.leak();
        VMM_COUNTERS.record_alloc((region.size() / PAGE_SIZE) as u64);
        let va = region
            .start_address()
            .to_va::<PageOffsetTranslator>()
            .cast::<u8>()
            .as_ptr_mut();

        // Zero-initialize committed pages to satisfy `KernelVmm::alloc_pages` contract.
        unsafe {
            ptr::write_bytes(va, 0, region.size());
        }

        debug_assert!(va.addr().is_multiple_of(align));
        va
    }

    unsafe fn free_pages(ptr: *mut u8, size: usize, _committed: bool) {
        if ptr.is_null() || size == 0 {
            return;
        }
        let Some(page_alloc) = PAGE_ALLOC.get() else {
            return;
        };

        let addr = ptr.addr();
        if addr < ArchImpl::PAGE_OFFSET {
            return;
        }

        let pa = PA::from_value(addr - ArchImpl::PAGE_OFFSET);
        VMM_COUNTERS.record_free(size.div_ceil(PAGE_SIZE) as u64);
        // SAFETY: `ptr` originated from `ElysiaKernelVmm::alloc_pages` via `PageAllocation::leak()`.
        // `FrameAllocatorInner::free_frames` reads the original buddy order from `AllocatedHead`.
        unsafe {
            drop(page_alloc.alloc_from_region(PhysMemoryRegion::new(pa, size)));
        }
    }

    #[inline]
    fn cpu_id() -> usize {
        ArchImpl::id()
    }

    #[inline]
    fn irq_save() -> usize {
        ArchImpl::disable_interrupts() as usize
    }

    #[inline]
    unsafe fn irq_restore(flags: usize) {
        ArchImpl::restore_interrupt_state(flags as _);
    }

    #[inline]
    fn now_ms() -> u64 {
        if SYS_TIMER.get().is_none() {
            return 0;
        }
        (uptime().as_millis() as u64).saturating_add(1)
    }
}

#[inline]
unsafe fn per_cpu_tls_get(key: usize) -> *mut c_void {
    if key >= MAX_KERNEL_TLS_KEYS {
        return ptr::null_mut();
    }
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::percpu::elymalloc_tls_get(key)
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::arch::arm64::memory::heap::elymalloc_tls_get(key)
    }
    #[cfg(target_arch = "riscv64")]
    {
        ptr::null_mut()
    }
}

#[inline]
unsafe fn per_cpu_tls_set(key: usize, val: *mut c_void) {
    if key >= MAX_KERNEL_TLS_KEYS {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::percpu::elymalloc_tls_set(key, val);
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::arch::arm64::memory::heap::elymalloc_tls_set(key, val);
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = val;
    }
}

/// Non-allocating fatal corruption handler invoked if ElyMalloc detects a
/// canary, encoded free-list, or double-free violation.
fn heap_corruption_abort() -> ! {
    ArchImpl::disable_interrupts();
    VMM_COUNTERS.record_corruption();
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::serial::emergency_write_fmt(format_args!(
            "FATAL: ElyMalloc memory corruption detected on CPU {}\n",
            ArchImpl::id(),
        ));
        crate::arch::x86_64::debug::dump_backtrace(
            crate::arch::x86_64::debug::current_rbp(),
            crate::arch::x86_64::debug::current_rip(),
        );
        crate::arch::x86_64::debug::dump_heap_health_emergency();
        crate::arch::x86_64::serial::emergency_write_fmt(format_args!("ELYSIA_EXIT=1\n"));
    }
    ArchImpl::power_off()
}

static ELYSIA_KERNEL_HOOKS: KernelHooks = {
    let mut hooks = KernelHooks::from_vmm::<ElysiaKernelVmm>();
    hooks.per_cpu_slot_get = Some(per_cpu_tls_get);
    hooks.per_cpu_slot_set = Some(per_cpu_tls_set);
    hooks.abort = Some(heap_corruption_abort);
    hooks
};

/// Registers Elysia's `KernelVmm` hooks with `ElyMalloc` and initializes the
/// BSP's per-CPU `Theap`. Must be called once after `PAGE_ALLOC` is online.
pub fn init_bsp() {
    #[cfg(target_arch = "aarch64")]
    crate::arch::arm64::memory::heap::init_tls_for_this_cpu();

    let installed = install_hooks(&ELYSIA_KERNEL_HOOKS);
    assert!(installed, "ElyMalloc kernel hooks already installed");

    elymalloc_core::init();
}

/// Initializes per-CPU `ElyMalloc` TLS + dedicated `Theap` on a secondary CPU.
pub fn init_for_this_cpu() {
    #[cfg(target_arch = "aarch64")]
    crate::arch::arm64::memory::heap::init_tls_for_this_cpu();

    // Eagerly bind this CPU's dedicated `Theap` (`tid = cpu_id + 1`).
    unsafe {
        let _ = elymalloc_core::theap_get_default();
    }
}
