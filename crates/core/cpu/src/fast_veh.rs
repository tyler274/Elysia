//! Clean-room Fast-VEH user exception dispatch (`SA_SIGINFO` POSIX fallback)
//! and dual `FS_BASE`/`GS_BASE` (`aarch64` `TPIDR_EL0`/`TPIDRRO_EL0`) TEB context
//! switching invariants (`DAB-1716`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::hybrid_abi::{KERNEL_VA_BASE_48, TEB_ALIGN, USER_VA_LIMIT_48};

/// Maximum nested Fast-VEH exception frames before failing closed.
pub const MAX_VEH_NESTED_DEPTH: u8 = 16;
/// Maximum registered Fast-VEH handlers per process.
pub const MAX_VEH_HANDLERS: usize = 32;
/// Unprivileged x86-64 `RFLAGS` bits permitted to be restored from user context.
/// Excludes `IOPL`, `NT`, `VM`, `VIF`, `VIP`, and `IF` privilege escalation bits.
pub const VEH_USER_RFLAGS_MASK: u64 = 0x0000_0000_0000_0CD5;

/// Exception dispatch backend selected for a user fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehDispatchPath {
    /// Direct Elysia Fast-VEH user trampoline (zero extra signal round-trip).
    FastVeh,
    /// POSIX `SA_SIGINFO` fallback path for non-VEH handlers.
    PosixSigInfoFallback,
}

/// Disposition returned by a Fast-VEH handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehDisposition {
    /// Resume execution at the validated restored context.
    ContinueExecution,
    /// Continue searching remaining handlers (or fall back to `SA_SIGINFO`).
    ContinueSearch,
    /// Terminate the faulting thread immediately.
    Fatal,
}

/// Saved user-mode exception frame checked before trampoline entry or restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VehContextFrame {
    /// Restored instruction pointer (`RIP` / `PC`).
    pub ip: u64,
    /// Restored stack pointer (`RSP` / `SP`).
    pub sp: u64,
    /// Restored flags register (`RFLAGS` / `PSTATE`).
    pub flags: u64,
    /// User `FS_BASE` (x86-64) or `TPIDR_EL0` (aarch64).
    pub tls_primary: u64,
    /// User `GS_BASE` (x86-64, swapped via `SWAPGS`) or `TPIDRRO_EL0` (aarch64).
    pub tls_secondary: u64,
    /// Current nesting depth (`0..MAX_VEH_NESTED_DEPTH`).
    pub nested_depth: u8,
}

/// Dual-register TEB switching mode on x86-64 and aarch64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DualTebMode {
    /// x86-64 `RDFSBASE`/`WRFSBASE` + `RDGSBASE`/`WRGSBASE` with `SWAPGS` guard.
    X86FsGsBase,
    /// x86-64 MSR fallback (`IA32_FS_BASE` / `IA32_KERNEL_GS_BASE`).
    X86MsrFallback,
    /// aarch64 `TPIDR_EL0` / `TPIDRRO_EL0` register pair.
    Aarch64Tpidr,
}

/// Errors returned by Fast-VEH and dual-TEB validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehError {
    /// Nested exception depth reached [`MAX_VEH_NESTED_DEPTH`].
    NestedDepthExceeded,
    /// Restored pointer is zero, non-canonical, or in kernel address space.
    InvalidUserAddress,
    /// Restored TLS base violates 16-byte alignment or collides with kernel `GS_BASE`.
    InvalidTlsBase,
    /// Restored `RFLAGS` attempted to modify privileged bits.
    PrivilegedFlagsViolation,
    /// Stack pointer violates 16-byte ABI alignment.
    UnalignedStack,
}

/// Returns `true` iff `addr` is a non-zero canonical 48-bit user virtual address.
#[inline]
#[must_use]
pub const fn is_canonical_user_va(addr: u64) -> bool {
    addr != 0 && addr < USER_VA_LIMIT_48
}

/// Selects Fast-VEH vs POSIX `SA_SIGINFO` fallback while enforcing bounded nesting.
pub const fn select_veh_dispatch(
    has_fast_veh: bool,
    nested_depth: u8,
) -> Result<VehDispatchPath, VehError> {
    if nested_depth >= MAX_VEH_NESTED_DEPTH {
        return Err(VehError::NestedDepthExceeded);
    }
    if has_fast_veh {
        Ok(VehDispatchPath::FastVeh)
    } else {
        Ok(VehDispatchPath::PosixSigInfoFallback)
    }
}

/// Validates a dual `FS_BASE`/`GS_BASE` TEB switch ensuring `SWAPGS` safety.
///
/// Rejects kernel-space, non-canonical, unaligned bases, and any attempt to set
/// user `GS_BASE` equal to `kernel_gs_base`.
pub const fn validate_dual_teb_switch(
    next_fs_base: u64,
    next_gs_base: u64,
    kernel_gs_base: u64,
    has_fsgsbase: bool,
) -> Result<DualTebMode, VehError> {
    if !is_canonical_user_va(next_fs_base) || !is_canonical_user_va(next_gs_base) {
        return Err(VehError::InvalidUserAddress);
    }
    if (next_fs_base & (TEB_ALIGN - 1)) != 0 || (next_gs_base & (TEB_ALIGN - 1)) != 0 {
        return Err(VehError::InvalidTlsBase);
    }
    if kernel_gs_base < KERNEL_VA_BASE_48 || next_gs_base == kernel_gs_base {
        return Err(VehError::InvalidTlsBase);
    }
    if has_fsgsbase {
        Ok(DualTebMode::X86FsGsBase)
    } else {
        Ok(DualTebMode::X86MsrFallback)
    }
}

/// Validates an aarch64 `TPIDR_EL0`/`TPIDRRO_EL0` dual-TEB register pair.
pub const fn validate_aarch64_tpidr_pair(
    tpidr_el0: u64,
    tpidrro_el0: u64,
) -> Result<DualTebMode, VehError> {
    if !is_canonical_user_va(tpidr_el0) || !is_canonical_user_va(tpidrro_el0) {
        return Err(VehError::InvalidUserAddress);
    }
    if (tpidr_el0 & (TEB_ALIGN - 1)) != 0 || (tpidrro_el0 & (TEB_ALIGN - 1)) != 0 {
        return Err(VehError::InvalidTlsBase);
    }
    Ok(DualTebMode::Aarch64Tpidr)
}

/// Validates a user-mode exception context restored from a Fast-VEH handler.
pub const fn validate_veh_restore(
    restored: &VehContextFrame,
    kernel_gs_base: u64,
) -> Result<VehContextFrame, VehError> {
    if restored.nested_depth >= MAX_VEH_NESTED_DEPTH {
        return Err(VehError::NestedDepthExceeded);
    }
    if !is_canonical_user_va(restored.ip) || !is_canonical_user_va(restored.sp) {
        return Err(VehError::InvalidUserAddress);
    }
    if (restored.sp & 0xF) != 0 {
        return Err(VehError::UnalignedStack);
    }
    if let Err(e) = validate_dual_teb_switch(
        restored.tls_primary,
        restored.tls_secondary,
        kernel_gs_base,
        true,
    ) {
        return Err(e);
    }
    // Preserve reserved bit 1 (always 1 in x86 RFLAGS) and mask out privileged bits.
    let safe_flags = (restored.flags & VEH_USER_RFLAGS_MASK) | 0x2;
    Ok(VehContextFrame {
        flags: safe_flags,
        ..*restored
    })
}

/// Lock-free Fast-VEH dispatch telemetry counter (tracks fast vs fallback exits).
pub struct AtomicVehStats {
    fast_hits: AtomicU64,
    fallbacks: AtomicU64,
}

impl Default for AtomicVehStats {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicVehStats {
    /// Creates zeroed telemetry counters.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fast_hits: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
        }
    }

    /// Creates zeroed telemetry counters under `cfg(all(test, loom))`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            fast_hits: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
        }
    }

    /// Records one dispatch outcome.
    pub fn record(&self, path: VehDispatchPath) {
        match path {
            VehDispatchPath::FastVeh => {
                self.fast_hits.fetch_add(1, Ordering::Relaxed);
            }
            VehDispatchPath::PosixSigInfoFallback => {
                self.fallbacks.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Reads `(fast_hits, fallbacks)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.fast_hits.load(Ordering::Acquire),
            self.fallbacks.load(Ordering::Acquire),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KGS: u64 = 0xFFFF_8000_0001_0000;

    #[test]
    fn fast_veh_dispatch_and_restore_mask_privileged_bits() {
        assert_eq!(select_veh_dispatch(true, 0), Ok(VehDispatchPath::FastVeh));
        assert_eq!(
            select_veh_dispatch(false, 3),
            Ok(VehDispatchPath::PosixSigInfoFallback)
        );
        assert_eq!(
            select_veh_dispatch(true, MAX_VEH_NESTED_DEPTH),
            Err(VehError::NestedDepthExceeded)
        );

        let frame = VehContextFrame {
            ip: 0x0040_1000,
            sp: 0x007F_0000,
            flags: 0xFFFF_FFFF, // attempts IOPL/NT/VM/IF overwrite
            tls_primary: 0x0010_0000,
            tls_secondary: 0x0010_1000,
            nested_depth: 1,
        };
        let safe = validate_veh_restore(&frame, KGS).expect("valid restore");
        assert_eq!(safe.flags, VEH_USER_RFLAGS_MASK | 0x2);

        let bad_ip = VehContextFrame { ip: KGS, ..frame };
        assert_eq!(
            validate_veh_restore(&bad_ip, KGS),
            Err(VehError::InvalidUserAddress)
        );
    }

    #[test]
    fn dual_teb_switch_swapgs_and_aarch64_parity() {
        assert_eq!(
            validate_dual_teb_switch(0x10_0000, 0x10_1000, KGS, true),
            Ok(DualTebMode::X86FsGsBase)
        );
        assert_eq!(
            validate_dual_teb_switch(0x10_0000, 0x10_1000, KGS, false),
            Ok(DualTebMode::X86MsrFallback)
        );
        assert_eq!(
            validate_dual_teb_switch(0x10_0000, KGS, KGS, true),
            Err(VehError::InvalidUserAddress)
        );
        assert_eq!(
            validate_dual_teb_switch(0x10_0008, 0x10_1000, KGS, true),
            Err(VehError::InvalidTlsBase)
        );
        assert_eq!(
            validate_aarch64_tpidr_pair(0x20_0000, 0x20_1000),
            Ok(DualTebMode::Aarch64Tpidr)
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_veh_stats_preserves_counts() {
        loom::model(|| {
            let stats = Arc::new(AtomicVehStats::new());
            let s1 = Arc::clone(&stats);
            let s2 = Arc::clone(&stats);
            let t1 = thread::spawn(move || s1.record(VehDispatchPath::FastVeh));
            let t2 = thread::spawn(move || s2.record(VehDispatchPath::PosixSigInfoFallback));
            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(stats.snapshot(), (1, 1));
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_veh_restore_never_leaks_kernel_va_or_priv_flags() {
        let ip: u64 = kani::any();
        let sp: u64 = kani::any();
        let flags: u64 = kani::any();
        let fs: u64 = kani::any();
        let gs: u64 = kani::any();
        let kgs: u64 = kani::any();
        let depth: u8 = kani::any();
        let frame = VehContextFrame {
            ip,
            sp,
            flags,
            tls_primary: fs,
            tls_secondary: gs,
            nested_depth: depth,
        };
        if let Ok(safe) = validate_veh_restore(&frame, kgs) {
            assert!(safe.ip != 0 && safe.ip < USER_VA_LIMIT_48);
            assert!(safe.sp != 0 && safe.sp < USER_VA_LIMIT_48 && (safe.sp & 0xF) == 0);
            assert!(safe.tls_primary < USER_VA_LIMIT_48 && safe.tls_secondary < USER_VA_LIMIT_48);
            assert!(safe.nested_depth < MAX_VEH_NESTED_DEPTH);
            assert_eq!(safe.flags & !VEH_USER_RFLAGS_MASK, 0x2);
        }
    }
}
