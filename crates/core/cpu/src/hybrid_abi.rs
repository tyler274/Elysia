//! Pure-safe `FSGSBASE` TEB fast-switch and WoW64 / ARM64EC hybrid ABI invariants.
//!
//! Covers `DAB-280`:
//! - Strict canonical 48-bit user virtual-address checks for `ARCH_SET_FS` /
//!   `WRFSBASE` / `IA32_FS_BASE` writes (rejecting the non-canonical hole,
//!   kernel space, and all-ones poison values).
//! - Fast-switch selection (`RDFSBASE`/`WRFSBASE` when `CR4.FSGSBASE` is active,
//!   `IA32_FS_BASE` MSR otherwise) with kernel `GS_BASE` integrity validation.
//! - WoW64 32-bit/64-bit TEB pair invariants (`teb64 != teb32`, 32-bit bounds,
//!   alignment, non-zero checks).
//! - ARM64EC hybrid transition invariants (`x18 == teb`, 4-byte aligned PC,
//!   16-byte aligned SP and TEB, user VA bounds).
//! - Lock-free monotonic ABI-mode latch with `loom` DPOR verification.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Exclusive upper bound of canonical 48-bit user virtual addresses.
pub const USER_VA_LIMIT_48: u64 = 0x0000_8000_0000_0000;

/// Inclusive lower bound of canonical 48-bit kernel virtual addresses.
pub const KERNEL_VA_BASE_48: u64 = 0xFFFF_8000_0000_0000;

/// Exclusive upper bound of 32-bit WoW64 virtual addresses (4 GiB).
pub const WOW64_VA_LIMIT_32: u64 = 0x0000_0001_0000_0000;

/// Required alignment (in bytes) for NT TEB base pointers.
pub const TEB_ALIGN: u64 = 16;

/// Required stack pointer alignment (in bytes) for 32-bit WoW64 transitions.
pub const WOW64_SP_ALIGN: u64 = 4;

/// Required program counter alignment (in bytes) for ARM64EC transitions.
pub const ARM64EC_PC_ALIGN: u64 = 4;

/// Required stack pointer alignment (in bytes) for ARM64EC transitions.
pub const ARM64EC_SP_ALIGN: u64 = 16;

/// All-ones hardware/MMIO poison sentinel (`u64::MAX`).
pub const POISON_ADDR_U64: u64 = u64::MAX;

/// Rejection reason for a TEB fast-switch or hybrid ABI transition check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridAbiError {
    /// Address equals the all-ones poison sentinel (`u64::MAX`).
    PoisonedAddress,
    /// Address falls inside the x86_64 48-bit non-canonical hole.
    NonCanonical,
    /// User-space address falls in the kernel virtual address half.
    KernelAddress,
    /// Expected kernel `GS_BASE` pointer is not a canonical kernel address.
    InvalidKernelGsBase,
    /// Required TEB pointer is zero (null).
    NullTeb,
    /// Required PC or SP pointer is zero (null).
    NullPointer,
    /// Pointer violates required ABI alignment.
    Unaligned,
    /// WoW64 32-bit address exceeds the 4 GiB compatibility window.
    OutOf32BitRange,
    /// `teb64` and `teb32` alias the same address.
    CollidingTebPair,
    /// ARM64EC `x18` platform register does not match the active TEB pointer.
    X18TebMismatch,
    /// Attempted to downgrade or mutate a locked guest ABI mode.
    ModeLocked,
}

/// Mechanism selected for reading or writing the user `FS` TLS/TEB base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsGsBaseMode {
    /// Fast unprivileged-capable `RDFSBASE`/`WRFSBASE` (`CR4.FSGSBASE == 1`).
    FsGsBase,
    /// Fallback `IA32_FS_BASE` MSR access (`CR4.FSGSBASE == 0`).
    MsrFallback,
}

/// Guest ABI execution mode encoded in a thread's monotonic ABI latch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum GuestAbiMode {
    /// Native 64-bit guest thread (default unlocked state).
    Native64 = 0,
    /// WoW64 32-bit compatibility mode backed by a dual `teb64`/`teb32` pair.
    Wow64Compat32 = 1,
    /// ARM64EC hybrid emulation/native transition mode (`x18 == TEB`).
    Arm64EcHybrid = 2,
}

impl GuestAbiMode {
    /// Decode a raw `u64` tag back to a [`GuestAbiMode`].
    #[must_use]
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Native64),
            1 => Some(Self::Wow64Compat32),
            2 => Some(Self::Arm64EcHybrid),
            _ => None,
        }
    }
}

/// Validated TEB fast-switch plan produced by [`validate_teb_fast_switch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TebSwitchPlan {
    /// Selected instruction path (`WRFSBASE` vs `IA32_FS_BASE` MSR).
    pub mode: FsGsBaseMode,
    /// Previous user `FS` base value.
    pub prev_fs_base: u64,
    /// Validated next user `FS` base value.
    pub next_fs_base: u64,
    /// Kernel `GS_BASE` verified unchanged and canonical (or `0` if inactive).
    pub kernel_gs_base: u64,
}

/// Returns `true` iff `addr` is canonical under 48-bit virtual addressing.
#[must_use]
pub const fn is_canonical_48(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

/// Validates a user-space `FS` base address for `ARCH_SET_FS` / `WRFSBASE` /
/// `IA32_FS_BASE`. Allows `0` (POSIX clear TLS base) and rejects poison,
/// non-canonical, and kernel-space values.
pub const fn validate_user_fs_base(addr: u64) -> Result<u64, HybridAbiError> {
    if addr == POISON_ADDR_U64 {
        return Err(HybridAbiError::PoisonedAddress);
    }
    if !is_canonical_48(addr) {
        return Err(HybridAbiError::NonCanonical);
    }
    if addr >= USER_VA_LIMIT_48 {
        return Err(HybridAbiError::KernelAddress);
    }
    Ok(addr)
}

/// Validates a non-null, 16-byte-aligned NT TEB pointer in canonical user space.
pub const fn validate_user_teb_base(teb: u64) -> Result<u64, HybridAbiError> {
    match validate_user_fs_base(teb) {
        Ok(0) => Err(HybridAbiError::NullTeb),
        Ok(v) if (v & (TEB_ALIGN - 1)) != 0 => Err(HybridAbiError::Unaligned),
        Ok(v) => Ok(v),
        Err(e) => Err(e),
    }
}

/// Validates a `FSGSBASE` (or MSR fallback) TEB fast-switch while ensuring the
/// active kernel `GS_BASE` (if non-zero) remains a canonical kernel pointer.
pub const fn validate_teb_fast_switch(
    prev_fs_base: u64,
    next_fs_base: u64,
    kernel_gs_base: u64,
    cr4_fsgsbase: bool,
) -> Result<TebSwitchPlan, HybridAbiError> {
    let validated_next = match validate_user_fs_base(next_fs_base) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if kernel_gs_base != 0
        && (kernel_gs_base == POISON_ADDR_U64
            || !is_canonical_48(kernel_gs_base)
            || kernel_gs_base < KERNEL_VA_BASE_48)
    {
        return Err(HybridAbiError::InvalidKernelGsBase);
    }
    let mode = if cr4_fsgsbase {
        FsGsBaseMode::FsGsBase
    } else {
        FsGsBaseMode::MsrFallback
    };
    Ok(TebSwitchPlan {
        mode,
        prev_fs_base,
        next_fs_base: validated_next,
        kernel_gs_base,
    })
}

/// Validates a WoW64 dual-TEB pair and 32-bit compatibility stack pointer.
pub const fn validate_wow64_teb_pair(
    teb64: u64,
    teb32: u64,
    sp32: u64,
) -> Result<(), HybridAbiError> {
    let validated_teb64 = match validate_user_teb_base(teb64) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if teb32 == POISON_ADDR_U64 {
        return Err(HybridAbiError::PoisonedAddress);
    }
    if teb32 == 0 {
        return Err(HybridAbiError::NullTeb);
    }
    if teb32 >= WOW64_VA_LIMIT_32 {
        return Err(HybridAbiError::OutOf32BitRange);
    }
    if (teb32 & (TEB_ALIGN - 1)) != 0 {
        return Err(HybridAbiError::Unaligned);
    }
    if validated_teb64 == teb32 {
        return Err(HybridAbiError::CollidingTebPair);
    }
    if sp32 == POISON_ADDR_U64 {
        return Err(HybridAbiError::PoisonedAddress);
    }
    if sp32 == 0 {
        return Err(HybridAbiError::NullPointer);
    }
    if sp32 >= WOW64_VA_LIMIT_32 {
        return Err(HybridAbiError::OutOf32BitRange);
    }
    if (sp32 & (WOW64_SP_ALIGN - 1)) != 0 {
        return Err(HybridAbiError::Unaligned);
    }
    Ok(())
}

/// Validates an ARM64EC hybrid transition frame (`x18 == teb`, 4-byte aligned
/// user `pc`, 16-byte aligned user `sp` and `teb`).
pub const fn validate_arm64ec_transition(
    pc: u64,
    sp: u64,
    teb: u64,
    x18_platform_reg: u64,
) -> Result<(), HybridAbiError> {
    let validated_teb = match validate_user_teb_base(teb) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if x18_platform_reg != validated_teb {
        return Err(HybridAbiError::X18TebMismatch);
    }
    let validated_pc = match validate_user_fs_base(pc) {
        Ok(0) => return Err(HybridAbiError::NullPointer),
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if (validated_pc & (ARM64EC_PC_ALIGN - 1)) != 0 {
        return Err(HybridAbiError::Unaligned);
    }
    let validated_sp = match validate_user_fs_base(sp) {
        Ok(0) => return Err(HybridAbiError::NullPointer),
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if (validated_sp & (ARM64EC_SP_ALIGN - 1)) != 0 {
        return Err(HybridAbiError::Unaligned);
    }
    Ok(())
}

const LATCH_LOCK_BIT: u64 = 1 << 63;
const LATCH_MODE_MASK: u64 = 0x3;

/// Lock-free monotonic per-thread guest ABI latch.
///
/// Once locked to a [`GuestAbiMode`], concurrent callers can observe the mode
/// but can never transition or downgrade it.
pub struct AtomicGuestAbiLatch {
    state: AtomicU64,
}

impl AtomicGuestAbiLatch {
    /// Creates an unlocked latch initialized to [`GuestAbiMode::Native64`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(GuestAbiMode::Native64 as u64),
        }
    }

    /// Reads the current `(mode, locked)` pair with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> (GuestAbiMode, bool) {
        let raw = self.state.load(Ordering::Acquire);
        let mode = GuestAbiMode::from_raw(raw & LATCH_MODE_MASK).unwrap_or(GuestAbiMode::Native64);
        let locked = (raw & LATCH_LOCK_BIT) != 0;
        (mode, locked)
    }

    /// Atomically locks the thread's ABI mode. Succeeds for at most one
    /// winning mode transition; repeated identical lock requests return `Ok`.
    pub fn lock_mode(&self, mode: GuestAbiMode) -> Result<(), HybridAbiError> {
        let desired = (mode as u64) | LATCH_LOCK_BIT;
        match self.state.compare_exchange(
            GuestAbiMode::Native64 as u64,
            desired,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(observed) if observed == desired => Ok(()),
            Err(_) => Err(HybridAbiError::ModeLocked),
        }
    }
}

impl Default for AtomicGuestAbiLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn canonical_and_user_fs_base_checks() {
        assert_eq!(validate_user_fs_base(0), Ok(0));
        assert_eq!(
            validate_user_fs_base(0x0000_7FFF_FFFF_FFF0),
            Ok(0x0000_7FFF_FFFF_FFF0)
        );
        assert_eq!(
            validate_user_fs_base(USER_VA_LIMIT_48),
            Err(HybridAbiError::NonCanonical)
        );
        assert_eq!(
            validate_user_fs_base(0xFFFF_7FFF_FFFF_FFFF),
            Err(HybridAbiError::NonCanonical)
        );
        assert_eq!(
            validate_user_fs_base(KERNEL_VA_BASE_48),
            Err(HybridAbiError::KernelAddress)
        );
        assert_eq!(
            validate_user_fs_base(POISON_ADDR_U64),
            Err(HybridAbiError::PoisonedAddress)
        );
    }

    #[test]
    fn teb_fast_switch_selects_mode_and_checks_kernel_gs() {
        let plan_fast =
            validate_teb_fast_switch(0x1000, 0x2000, KERNEL_VA_BASE_48 + 0x4000, true).unwrap();
        assert_eq!(plan_fast.mode, FsGsBaseMode::FsGsBase);
        assert_eq!(plan_fast.next_fs_base, 0x2000);

        let plan_msr = validate_teb_fast_switch(0x2000, 0, 0, false).unwrap();
        assert_eq!(plan_msr.mode, FsGsBaseMode::MsrFallback);
        assert_eq!(plan_msr.next_fs_base, 0);

        assert_eq!(
            validate_teb_fast_switch(0x1000, 0x2000, 0x4000, true),
            Err(HybridAbiError::InvalidKernelGsBase)
        );
        assert_eq!(
            validate_teb_fast_switch(0x1000, 0x2000, POISON_ADDR_U64, true),
            Err(HybridAbiError::InvalidKernelGsBase)
        );
        assert_eq!(
            validate_teb_fast_switch(0x1000, KERNEL_VA_BASE_48, KERNEL_VA_BASE_48, true),
            Err(HybridAbiError::KernelAddress)
        );
    }

    #[test]
    fn wow64_teb_pair_and_arm64ec_invariants() {
        assert_eq!(
            validate_wow64_teb_pair(0x0000_0002_0000_1000, 0x0010_2000, 0x00F0_FFFC),
            Ok(())
        );
        assert_eq!(
            validate_wow64_teb_pair(0x0010_2000, 0x0010_2000, 0x00F0_FFFC),
            Err(HybridAbiError::CollidingTebPair)
        );
        assert_eq!(
            validate_wow64_teb_pair(0x0000_0002_0000_1000, WOW64_VA_LIMIT_32, 0x00F0_FFFC),
            Err(HybridAbiError::OutOf32BitRange)
        );
        assert_eq!(
            validate_wow64_teb_pair(0x0000_0002_0000_1008, 0x0010_2000, 0x00F0_FFFC),
            Err(HybridAbiError::Unaligned)
        );
        assert_eq!(
            validate_wow64_teb_pair(0x0000_0002_0000_1000, 0x0010_2000, 0x00F0_FFFE),
            Err(HybridAbiError::Unaligned)
        );
        assert_eq!(
            validate_wow64_teb_pair(0, 0x0010_2000, 0x00F0_FFFC),
            Err(HybridAbiError::NullTeb)
        );

        assert_eq!(
            validate_arm64ec_transition(0x40_1004, 0x70_0000, 0x50_2000, 0x50_2000),
            Ok(())
        );
        assert_eq!(
            validate_arm64ec_transition(0x40_1004, 0x70_0000, 0x50_2000, 0x50_2010),
            Err(HybridAbiError::X18TebMismatch)
        );
        assert_eq!(
            validate_arm64ec_transition(0x40_1002, 0x70_0000, 0x50_2000, 0x50_2000),
            Err(HybridAbiError::Unaligned)
        );
        assert_eq!(
            validate_arm64ec_transition(0x40_1004, 0x70_0008, 0x50_2000, 0x50_2000),
            Err(HybridAbiError::Unaligned)
        );
        assert_eq!(
            validate_arm64ec_transition(POISON_ADDR_U64, 0x70_0000, 0x50_2000, 0x50_2000),
            Err(HybridAbiError::PoisonedAddress)
        );
    }

    #[test]
    fn guest_abi_latch_is_monotonic() {
        let latch = AtomicGuestAbiLatch::new();
        assert_eq!(latch.load(), (GuestAbiMode::Native64, false));
        assert_eq!(latch.lock_mode(GuestAbiMode::Wow64Compat32), Ok(()));
        assert_eq!(latch.load(), (GuestAbiMode::Wow64Compat32, true));
        assert_eq!(latch.lock_mode(GuestAbiMode::Wow64Compat32), Ok(()));
        assert_eq!(
            latch.lock_mode(GuestAbiMode::Arm64EcHybrid),
            Err(HybridAbiError::ModeLocked)
        );
        assert_eq!(
            latch.lock_mode(GuestAbiMode::Native64),
            Err(HybridAbiError::ModeLocked)
        );
        assert_eq!(latch.load(), (GuestAbiMode::Wow64Compat32, true));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_guest_abi_latch_single_winner() {
        loom::model(|| {
            let latch = Arc::new(AtomicGuestAbiLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.lock_mode(GuestAbiMode::Wow64Compat32));
            let t2 = thread::spawn(move || l2.lock_mode(GuestAbiMode::Arm64EcHybrid));
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_ok(), r2.is_ok());
            let (mode, locked) = latch.load();
            assert!(locked);
            if r1.is_ok() {
                assert_eq!(mode, GuestAbiMode::Wow64Compat32);
            } else {
                assert_eq!(mode, GuestAbiMode::Arm64EcHybrid);
            }
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_validate_user_fs_base_sound() {
        let addr: u64 = kani::any();
        match validate_user_fs_base(addr) {
            Ok(v) => {
                assert_eq!(v, addr);
                assert_ne!(v, POISON_ADDR_U64);
                assert!(is_canonical_48(v));
                assert!(v < USER_VA_LIMIT_48);
            }
            Err(_) => {
                assert!(
                    addr == POISON_ADDR_U64 || !is_canonical_48(addr) || addr >= USER_VA_LIMIT_48
                );
            }
        }
    }

    #[kani::proof]
    fn kani_validate_wow64_teb_pair_sound() {
        let teb64: u64 = kani::any();
        let teb32: u64 = kani::any();
        let sp32: u64 = kani::any();
        if validate_wow64_teb_pair(teb64, teb32, sp32).is_ok() {
            assert!(teb64 != 0 && teb64 < USER_VA_LIMIT_48 && (teb64 & 15) == 0);
            assert!(teb32 != 0 && teb32 < WOW64_VA_LIMIT_32 && (teb32 & 15) == 0);
            assert_ne!(teb64, teb32);
            assert!(sp32 != 0 && sp32 < WOW64_VA_LIMIT_32 && (sp32 & 3) == 0);
        }
    }

    #[kani::proof]
    fn kani_validate_arm64ec_transition_sound() {
        let pc: u64 = kani::any();
        let sp: u64 = kani::any();
        let teb: u64 = kani::any();
        let x18: u64 = kani::any();
        if validate_arm64ec_transition(pc, sp, teb, x18).is_ok() {
            assert_eq!(x18, teb);
            assert!(teb != 0 && teb < USER_VA_LIMIT_48 && (teb & 15) == 0);
            assert!(pc != 0 && pc < USER_VA_LIMIT_48 && (pc & 3) == 0);
            assert!(sp != 0 && sp < USER_VA_LIMIT_48 && (sp & 15) == 0);
        }
    }
}
