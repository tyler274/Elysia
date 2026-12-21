//! Per-CPU `TPIDR_EL1`-backed TLS storage for `ElyMalloc` on `aarch64`.

use core::{
    arch::asm,
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

use elymalloc_core::platform::kernel::{MAX_CPUS, MAX_KERNEL_TLS_KEYS};
use elysia_lib::CpuOps;

use crate::arch::ArchImpl;

#[repr(C, align(64))]
struct Arm64CpuTls {
    slots: [AtomicPtr<c_void>; MAX_KERNEL_TLS_KEYS],
}

impl Arm64CpuTls {
    const fn new() -> Self {
        Self {
            slots: [const { AtomicPtr::new(ptr::null_mut()) }; MAX_KERNEL_TLS_KEYS],
        }
    }
}

static ARM64_CPU_TLS: [Arm64CpuTls; MAX_CPUS] = [const { Arm64CpuTls::new() }; MAX_CPUS];

/// Programs `TPIDR_EL1` on the current ARM64 core to point at its cache-line-padded
/// `ElyMalloc` TLS slot block.
pub fn init_tls_for_this_cpu() {
    let cpu = ArchImpl::id() % MAX_CPUS;
    let slot_ptr = &raw const ARM64_CPU_TLS[cpu];
    #[allow(clippy::pointers_in_nomem_asm_block)]
    // SAFETY: `TPIDR_EL1` is reserved for EL1 per-CPU kernel data.
    unsafe {
        asm!("msr TPIDR_EL1, {}", in(reg) slot_ptr, options(nostack, nomem));
    }
}

#[inline]
fn current_tls_block() -> &'static Arm64CpuTls {
    let mut ptr: *const Arm64CpuTls = ptr::null();
    // SAFETY: Reading `TPIDR_EL1` at EL1 is side-effect free.
    unsafe {
        asm!("mrs {}, TPIDR_EL1", out(reg) ptr, options(nostack, nomem));
    }
    if ptr.is_null() {
        &ARM64_CPU_TLS[ArchImpl::id() % MAX_CPUS]
    } else {
        // SAFETY: Populated exclusively from `&ARM64_CPU_TLS[cpu]` in `init_tls_for_this_cpu`.
        unsafe { &*ptr }
    }
}

/// Reads `ElyMalloc` per-CPU TLS slot `key` directly via `TPIDR_EL1`.
#[inline]
pub fn elymalloc_tls_get(key: usize) -> *mut c_void {
    current_tls_block().slots[key].load(Ordering::Acquire)
}

/// Writes `ElyMalloc` per-CPU TLS slot `key` directly via `TPIDR_EL1`.
#[inline]
pub fn elymalloc_tls_set(key: usize, val: *mut c_void) {
    current_tls_block().slots[key].store(val, Ordering::Release);
}
