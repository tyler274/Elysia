//! Per-CPU `GSBASE` storage, `ElyMalloc` TLS slots, and zero-cost `IrqDisabled`
//! guard tokens for x86_64 SMP.

use core::{
    arch::asm,
    cell::SyncUnsafeCell,
    ffi::c_void,
    marker::PhantomData,
    mem::{offset_of, size_of},
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU64, Ordering},
};

use elymalloc_core::platform::kernel::MAX_KERNEL_TLS_KEYS;

use super::cpu_ops::{self, IA32_GS_BASE, IA32_KERNEL_GS_BASE};

/// Maximum logical CPUs supported by static per-CPU x86_64 tables (GDT/TSS/GSBASE).
pub const MAX_CPUS: usize = 64;

/// Cache-line-aligned per-CPU control block addressed via `IA32_GS_BASE`.
#[repr(C, align(64))]
pub struct CpuLocal {
    /// Self-pointer at `gs:[0]` for single-instruction `&CpuLocal` lookup.
    pub self_ptr: AtomicPtr<CpuLocal>,
    /// Dense logical CPU index (`0..cpu_count`) at `gs:[8]`.
    pub cpu_id: usize,
    /// Hardware Local APIC / x2APIC ID for this CPU.
    pub apic_id: u32,
    /// Vector currently being dispatched by `InterruptManager` (`0` when idle).
    pub active_irq_vector: AtomicU8,
    /// `true` while executing in Ring 0 (`IF=0`), `false` while executing in Ring 3 (`IF=1`).
    pub in_kernel: AtomicBool,
    _pad: [u8; 2],
    /// Number of Local APIC timer interrupts handled on this CPU.
    pub timer_irqs: AtomicU64,
    /// Number of kernel IPIs handled on this CPU.
    pub ipi_irqs: AtomicU64,
    /// Top of this CPU's kernel stack loaded on `SYSCALL` entry (`gs:[40]`).
    pub kernel_rsp: u64,
    /// Temporary scratch slot saving user `RSP` on `SYSCALL` entry (`gs:[48]`).
    pub user_rsp_scratch: u64,
    /// Physical address of the active user PML4 loaded in `CR3` (`0` when using kernel PML4).
    pub active_pml4: AtomicU64,
    /// Direct `GSBASE`-backed per-CPU TLS slots for `ElyMalloc` (`Theap` ownership).
    pub elymalloc_tls: [AtomicPtr<c_void>; MAX_KERNEL_TLS_KEYS],
    /// Monotonic cross-CPU TLB shootdown request counter (on its own cache line).
    pub tlb_req: AtomicU64,
    /// Monotonic local TLB flush acknowledgment counter (`tlb_ack == tlb_req` when clean).
    pub tlb_ack: AtomicU64,
}

impl CpuLocal {
    const fn uninit() -> Self {
        Self {
            self_ptr: AtomicPtr::new(ptr::null_mut()),
            cpu_id: 0,
            apic_id: 0,
            active_irq_vector: AtomicU8::new(0),
            in_kernel: AtomicBool::new(true),
            _pad: [0; 2],
            timer_irqs: AtomicU64::new(0),
            ipi_irqs: AtomicU64::new(0),
            kernel_rsp: 0,
            user_rsp_scratch: 0,
            active_pml4: AtomicU64::new(0),
            elymalloc_tls: [const { AtomicPtr::new(ptr::null_mut()) }; MAX_KERNEL_TLS_KEYS],
            tlb_req: AtomicU64::new(0),
            tlb_ack: AtomicU64::new(0),
        }
    }
}

/// Byte offset of `CpuLocal::kernel_rsp` read by `stubs.S` (`%gs:40`).
pub const CPU_LOCAL_KERNEL_RSP_OFF: usize = offset_of!(CpuLocal, kernel_rsp);
/// Byte offset of `CpuLocal::user_rsp_scratch` used by `stubs.S` (`%gs:48`).
pub const CPU_LOCAL_USER_RSP_SCRATCH_OFF: usize = offset_of!(CpuLocal, user_rsp_scratch);

const _: () = {
    assert!(offset_of!(CpuLocal, self_ptr) == 0);
    assert!(offset_of!(CpuLocal, cpu_id) == 8);
    assert!(offset_of!(CpuLocal, apic_id) == 16);
    assert!(CPU_LOCAL_KERNEL_RSP_OFF == 40);
    assert!(CPU_LOCAL_USER_RSP_SCRATCH_OFF == 48);
    assert!(offset_of!(CpuLocal, active_pml4) == 56);
    assert!(offset_of!(CpuLocal, elymalloc_tls) == 64);
    assert!(offset_of!(CpuLocal, tlb_req) == 128);
    assert!(offset_of!(CpuLocal, tlb_ack) == 136);
    assert!(size_of::<CpuLocal>() == 192);
    assert!(align_of::<CpuLocal>() == 64);
};

// SAFETY: Each slot `CPU_LOCALS[cpu_id]` is initialized once by that CPU (or BSP
// for CPU 0) and accessed via `GSBASE` or atomic fields.
static CPU_LOCALS: [SyncUnsafeCell<CpuLocal>; MAX_CPUS] =
    [const { SyncUnsafeCell::new(CpuLocal::uninit()) }; MAX_CPUS];

/// Set to `true` once BSP has programmed `IA32_GS_BASE`.
static GSBASE_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// RAII interrupt-masking guard token that disables maskable interrupts on
/// creation and restores the prior `RFLAGS.IF` state on drop.
///
/// `!Send` and `!Sync` so it cannot be migrated across CPUs while held.
#[must_use = "dropping `IrqDisabled` immediately re-enables interrupts"]
pub struct IrqDisabled {
    flags: u64,
    _not_send_sync: PhantomData<*const ()>,
}

impl IrqDisabled {
    /// Masks local IRQs (`cli`) and captures the previous `RFLAGS`.
    #[inline]
    pub fn new() -> Self {
        Self {
            flags: cpu_ops::local_irq_save(),
            _not_send_sync: PhantomData,
        }
    }
}

impl Drop for IrqDisabled {
    #[inline]
    fn drop(&mut self) {
        cpu_ops::local_irq_restore(self.flags);
    }
}

/// Initializes `CPU_LOCALS[cpu_id]` and programs `IA32_GS_BASE` on the current CPU.
///
/// # Safety
/// Must be called on logical CPU `cpu_id` **after** `gdt::init_for_cpu(cpu_id)`
/// (loading `gs` with `0` clears `IA32_GS_BASE`). `cpu_id` must be `< MAX_CPUS`.
pub unsafe fn init_for_cpu(cpu_id: usize, apic_id: u32) {
    assert!(cpu_id < MAX_CPUS, "cpu_id {cpu_id} exceeds MAX_CPUS");

    let slot_ptr = CPU_LOCALS[cpu_id].get();
    // SAFETY: Exclusively owned by `cpu_id` during its bring-up before enabling IRQs.
    unsafe {
        (*slot_ptr).self_ptr.store(slot_ptr, Ordering::Relaxed);
        (*slot_ptr).cpu_id = cpu_id;
        (*slot_ptr).apic_id = apic_id;
        (*slot_ptr).active_irq_vector.store(0, Ordering::Relaxed);
        cpu_ops::wrmsr(IA32_GS_BASE, slot_ptr.addr() as u64);
        cpu_ops::wrmsr(IA32_KERNEL_GS_BASE, 0);
    }

    if cpu_id == 0 {
        GSBASE_INITIALIZED.store(true, Ordering::Release);
    }
}

/// Returns `true` once BSP per-CPU `GSBASE` storage has been initialized.
#[inline]
pub fn is_initialized() -> bool {
    GSBASE_INITIALIZED.load(Ordering::Acquire)
}

/// Returns the dense logical CPU ID (`0..cpu_count`) in `O(1)` via `gs:[8]`.
#[inline]
pub fn current_cpu_id() -> usize {
    if !GSBASE_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let id: usize;
    // SAFETY: `IA32_GS_BASE` points to `CPU_LOCALS[cpu_id]` where `cpu_id` is at offset 8.
    unsafe {
        asm!(
            "mov {0}, gs:[8]",
            out(reg) id,
            options(nostack, readonly, preserves_flags),
        );
    }
    id
}

/// Returns a reference to the current CPU's `CpuLocal` block via `gs:[0]`.
///
/// # Panics
/// Panics if called before `init_for_cpu` has programmed `IA32_GS_BASE`.
#[inline]
pub fn current() -> &'static CpuLocal {
    assert!(
        GSBASE_INITIALIZED.load(Ordering::Acquire),
        "x86_64 per-CPU GSBASE accessed before initialization"
    );
    let ptr: *const CpuLocal;
    // SAFETY: `IA32_GS_BASE` points to `CPU_LOCALS[cpu_id]` whose self-pointer is at offset 0.
    unsafe {
        asm!(
            "mov {0}, gs:[0]",
            out(reg) ptr,
            options(nostack, readonly, preserves_flags),
        );
        &*ptr
    }
}

/// Reads `ElyMalloc` per-CPU TLS slot `key` directly via `IA32_GS_BASE`
/// (with CPU 0 fallback if called before BSP `GSBASE` setup).
#[inline]
pub fn elymalloc_tls_get(key: usize) -> *mut c_void {
    let local = if GSBASE_INITIALIZED.load(Ordering::Acquire) {
        current()
    } else {
        // SAFETY: Early single-core BSP fallback before `GSBASE` is programmed.
        unsafe { &*CPU_LOCALS[0].get() }
    };
    local.elymalloc_tls[key].load(Ordering::Acquire)
}

/// Writes `ElyMalloc` per-CPU TLS slot `key` directly via `IA32_GS_BASE`.
#[inline]
pub fn elymalloc_tls_set(key: usize, val: *mut c_void) {
    let local = if GSBASE_INITIALIZED.load(Ordering::Acquire) {
        current()
    } else {
        // SAFETY: Early single-core BSP fallback before `GSBASE` is programmed.
        unsafe { &*CPU_LOCALS[0].get() }
    };
    local.elymalloc_tls[key].store(val, Ordering::Release);
}

/// Updates the per-CPU kernel stack top used on `SYSCALL` entry (`gs:[40]`).
///
/// # Safety
/// `stack_top` must be a valid 16-byte-aligned top of the kernel stack for `cpu_id`.
pub unsafe fn set_kernel_rsp(cpu_id: usize, stack_top: u64) {
    assert!(cpu_id < MAX_CPUS, "cpu_id {cpu_id} exceeds MAX_CPUS");
    debug_assert!(stack_top.is_multiple_of(16));
    unsafe {
        (*CPU_LOCALS[cpu_id].get()).kernel_rsp = stack_top;
    }
}

/// Returns a reference to a specific logical CPU's `CpuLocal` block (for atomic telemetry).
#[inline]
pub fn cpu_local(cpu_id: usize) -> Option<&'static CpuLocal> {
    if cpu_id >= MAX_CPUS {
        return None;
    }
    // SAFETY: Atomic fields are safe to read across CPUs; non-atomic fields are written once at boot.
    Some(unsafe { &*CPU_LOCALS[cpu_id].get() })
}
