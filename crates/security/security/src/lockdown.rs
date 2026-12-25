//! Unified userspace exploit-primitive lockdown gate (`DAB-316`, `DAB-398`).
//!
//! Pure-safe `#![no_std]` policy layer unifying:
//! - OpenBSD-style `pinsyscalls` origin checking (`SIGABRT`)
//! - `MAP_STACK` stack-pivot checking (`SIGSEGV`)
//! - Monotonic `LOCKDOWN_*` feature latches (`0 -> 1` irreversible opt-in)
//! - Sealed protection-key tracking (`SealedPkeyTracker`) preventing reuse or
//!   freeing of any `PKU` key bound to an `mseal`-locked mapping
//! - Fail-closed `pkey_mprotect(2)` evaluation ordering (`mseal`/`memfd_secret`
//!   before key validation, `NX` stack enforcement, `W^X`, and `XOM` key-0 denial)
//!
//! Uses `loom::sync::atomic` strictly under `#[cfg(all(test, loom))]`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, AtomicU16, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, AtomicU16, Ordering};

use crate::mitigations::{
    MitigationPolicy, PKEY_COUNT, PROT_EXEC, PROT_WRITE, is_xom_request, validate_pkey,
};
use crate::pinsyscalls::{MapStackPolicy, PinDecision, PinSyscallsTable, StackDecision};

/// Lockdown bit enabling OpenBSD-style `pinsyscalls` origin enforcement.
pub const LOCKDOWN_PINSYSCALLS: u8 = 1 << 0;
/// Lockdown bit enabling `MAP_STACK` stack-pivot enforcement.
pub const LOCKDOWN_MAP_STACK: u8 = 1 << 1;
/// Lockdown bit enabling strict `mseal(2)` + `pkey_mprotect(2)` enforcement.
pub const LOCKDOWN_MSEAL_PKEY: u8 = 1 << 2;
/// Lockdown bit enabling `PKU` Execute-Only Memory (`XOM`) key invariants.
pub const LOCKDOWN_PKU_XOM: u8 = 1 << 3;
/// Mask covering all defined `LOCKDOWN_*` feature bits.
pub const LOCKDOWN_ALL_MASK: u8 =
    LOCKDOWN_PINSYSCALLS | LOCKDOWN_MAP_STACK | LOCKDOWN_MSEAL_PKEY | LOCKDOWN_PKU_XOM;

/// Unified enforcement verdict returned by exploit-lockdown gates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockdownVerdict {
    /// Request passed all enabled lockdown invariants.
    Allow,
    /// Syscall origin violated `pinsyscalls`; terminate with `SIGABRT`.
    DenySigAbrt,
    /// User stack pointer violated `MAP_STACK`; terminate with `SIGSEGV`.
    DenySigSegv,
    /// Memory protection or seal invariant denied the operation (`-EPERM`).
    DenyEperm,
    /// Invalid protection key, unsupported PKU state, or `XOM` without key (`-EINVAL`).
    DenyEinval,
}

impl LockdownVerdict {
    /// Returns `true` iff the verdict is [`LockdownVerdict::Allow`].
    #[inline]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Lock-free monotonic exploit-lockdown latch (`0 -> 1` bit transitions only).
///
/// Once any bit in [`LOCKDOWN_ALL_MASK`] is enabled via [`Self::enable`], it
/// remains permanently enabled for the lifetime of the process or partition.
#[derive(Debug)]
pub struct LockdownLatch {
    bits: AtomicU8,
}

impl Default for LockdownLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl LockdownLatch {
    /// Creates an unarmed latch with zero bits enabled.
    #[cfg(not(all(test, loom)))]
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    /// Creates an unarmed latch (non-`const` under `cfg(all(test, loom))`).
    #[cfg(all(test, loom))]
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    /// Permanently enables `mask` bits, rejecting unknown bits with [`LockdownVerdict::DenyEinval`].
    #[inline]
    pub fn enable(&self, mask: u8) -> Result<u8, LockdownVerdict> {
        if (mask & !LOCKDOWN_ALL_MASK) != 0 {
            return Err(LockdownVerdict::DenyEinval);
        }
        Ok(self.bits.fetch_or(mask, Ordering::AcqRel))
    }

    /// Reads the currently enabled lockdown bitmask with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn load(&self) -> u8 {
        self.bits.load(Ordering::Acquire)
    }

    /// Returns `true` iff every bit in `mask` is currently enabled.
    #[inline]
    #[must_use]
    pub fn is_enabled(&self, mask: u8) -> bool {
        (self.load() & mask) == mask
    }
}

/// Monotonic bitmap of `PKU` protection keys (`0..16`) bound to `mseal`-locked VMAs.
///
/// Once a non-zero key is sealed via [`Self::seal_key`], [`Self::can_free_key`]
/// permanently returns `false`, preventing key reuse from weakening `PKRU`
/// execute-only protection on sealed mappings.
#[derive(Debug)]
pub struct SealedPkeyTracker {
    sealed_mask: AtomicU16,
}

impl Default for SealedPkeyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SealedPkeyTracker {
    /// Creates a tracker with only default key `0` permanently pinned.
    #[cfg(not(all(test, loom)))]
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sealed_mask: AtomicU16::new(1),
        }
    }

    /// Creates a tracker with only default key `0` permanently pinned
    /// (non-`const` under `cfg(all(test, loom))`).
    #[cfg(all(test, loom))]
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            sealed_mask: AtomicU16::new(1),
        }
    }

    /// Permanently marks `pkey` (`1..=15`) as bound to an `mseal`-locked mapping.
    pub fn seal_key(&self, pkey: u8) -> Result<(), LockdownVerdict> {
        if (pkey as usize) >= PKEY_COUNT {
            return Err(LockdownVerdict::DenyEinval);
        }
        let bit = 1u16 << pkey;
        self.sealed_mask.fetch_or(bit, Ordering::AcqRel);
        Ok(())
    }

    /// Returns `true` iff `pkey` is valid (`< 16`) and sealed by at least one VMA.
    #[inline]
    #[must_use]
    pub fn is_key_sealed(&self, pkey: u8) -> bool {
        if (pkey as usize) >= PKEY_COUNT {
            return false;
        }
        (self.sealed_mask.load(Ordering::Acquire) & (1u16 << pkey)) != 0
    }

    /// Returns `true` iff `pkey` may safely be released via `pkey_free(2)`.
    ///
    /// Default key `0`, out-of-range keys, and any key bound to a sealed VMA
    /// return `false`.
    #[inline]
    #[must_use]
    pub fn can_free_key(&self, pkey: i32) -> bool {
        let Ok(key) = validate_pkey(pkey) else {
            return false;
        };
        if key == 0 {
            return false;
        }
        !self.is_key_sealed(key)
    }

    /// Returns the raw sealed key bitmap with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn sealed_mask(&self) -> u16 {
        self.sealed_mask.load(Ordering::Acquire)
    }
}

/// Evaluates `pkey_mprotect(2)` against all exploit-lockdown invariants in strict
/// fail-closed order:
///
/// 1. Sealed (`mseal(2)`) or `memfd_secret(2)` ranges return [`LockdownVerdict::DenyEperm`]
///    **before** protection-key validation so callers cannot probe sealed memory.
/// 2. Invalid protection keys (`< 0` or `>= 16`) return [`LockdownVerdict::DenyEinval`].
/// 3. Non-zero keys require `policy.enable_pku == true` ([`LockdownVerdict::DenyEinval`]).
/// 4. Stack VMAs with `PROT_EXEC` under `policy.enable_nx` return [`LockdownVerdict::DenyEperm`].
/// 5. Writable + executable (`W^X`) requests return [`LockdownVerdict::DenyEperm`].
/// 6. Execute-only (`XOM`) requests with default key `0` return [`LockdownVerdict::DenyEinval`].
/// 7. Non-zero unallocated keys return [`LockdownVerdict::DenyEinval`].
#[inline]
pub const fn evaluate_pkey_mprotect_lockdown(
    policy: MitigationPolicy,
    prot: u64,
    pkey: i32,
    is_sealed: bool,
    is_stack: bool,
    is_secret: bool,
    key_is_allocated: bool,
) -> LockdownVerdict {
    if is_sealed || is_secret {
        return LockdownVerdict::DenyEperm;
    }
    let key = match validate_pkey(pkey) {
        Ok(k) => k,
        Err(_) => return LockdownVerdict::DenyEinval,
    };
    if key != 0 && !policy.enable_pku {
        return LockdownVerdict::DenyEinval;
    }
    if policy.enable_nx && is_stack && (prot & PROT_EXEC) != 0 {
        return LockdownVerdict::DenyEperm;
    }
    if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
        return LockdownVerdict::DenyEperm;
    }
    if is_xom_request(prot) && key == 0 {
        return LockdownVerdict::DenyEinval;
    }
    if key != 0 && !key_is_allocated {
        return LockdownVerdict::DenyEinval;
    }
    LockdownVerdict::Allow
}

/// Evaluates syscall origin pinning (`pinsyscalls`) and `MAP_STACK` pivot
/// enforcement together.
///
/// Origin-pinning violations take precedence (`SIGABRT`) over stack-pivot
/// violations (`SIGSEGV`).
pub fn check_syscall_origin_and_stack<const P: usize, const S: usize>(
    pins: &PinSyscallsTable<P>,
    stacks: &MapStackPolicy<S>,
    syscall_nr: u32,
    rip: u64,
    rsp: u64,
) -> LockdownVerdict {
    if pins.check_syscall(syscall_nr, rip) == PinDecision::DenySigAbrt {
        return LockdownVerdict::DenySigAbrt;
    }
    if stacks.check_syscall_rsp(rsp) == StackDecision::DenySigSegv {
        return LockdownVerdict::DenySigSegv;
    }
    LockdownVerdict::Allow
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::mitigations::{CpuMitigationCaps, PROT_READ};
    use crate::pinsyscalls::{MAP_STACK, PAGE_SIZE, RipRange, StackKind, StackVma};

    fn pku_policy() -> MitigationPolicy {
        MitigationPolicy::from_caps(CpuMitigationCaps {
            nx: true,
            pku: true,
            ..CpuMitigationCaps::default()
        })
    }

    #[test]
    fn pkey_mprotect_lockdown_enforces_strict_precedence() {
        let nx = MitigationPolicy::nx_only();
        let pku = pku_policy();

        // Sealed and secret VMAs reject before invalid-key checks.
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(pku, PROT_READ, 99, true, false, false, false),
            LockdownVerdict::DenyEperm
        );
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(pku, PROT_READ, 99, false, false, true, false),
            LockdownVerdict::DenyEperm
        );

        // Invalid key and missing PKU support return DenyEinval.
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(pku, PROT_READ, -1, false, false, false, true),
            LockdownVerdict::DenyEinval
        );
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(nx, PROT_READ, 1, false, false, false, true),
            LockdownVerdict::DenyEinval
        );

        // NX stack and W^X return DenyEperm.
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(pku, PROT_EXEC, 2, false, true, false, true),
            LockdownVerdict::DenyEperm
        );
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(
                pku,
                PROT_WRITE | PROT_EXEC,
                2,
                false,
                false,
                false,
                true
            ),
            LockdownVerdict::DenyEperm
        );

        // XOM requires non-zero allocated key.
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(pku, PROT_EXEC, 0, false, false, false, true),
            LockdownVerdict::DenyEinval
        );
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(pku, PROT_EXEC, 3, false, false, false, false),
            LockdownVerdict::DenyEinval
        );
        assert_eq!(
            evaluate_pkey_mprotect_lockdown(pku, PROT_EXEC, 3, false, false, false, true),
            LockdownVerdict::Allow
        );
    }

    #[test]
    fn lockdown_latch_and_sealed_pkey_tracker_are_monotonic() {
        let latch = LockdownLatch::new();
        assert_eq!(latch.load(), 0);
        assert_eq!(latch.enable(1 << 7), Err(LockdownVerdict::DenyEinval));
        assert_eq!(
            latch.enable(LOCKDOWN_PINSYSCALLS | LOCKDOWN_MSEAL_PKEY),
            Ok(0)
        );
        assert!(latch.is_enabled(LOCKDOWN_PINSYSCALLS | LOCKDOWN_MSEAL_PKEY));
        assert!(!latch.is_enabled(LOCKDOWN_PKU_XOM));
        assert_eq!(
            latch.enable(LOCKDOWN_PKU_XOM),
            Ok(LOCKDOWN_PINSYSCALLS | LOCKDOWN_MSEAL_PKEY)
        );
        assert!(latch.is_enabled(LOCKDOWN_PINSYSCALLS | LOCKDOWN_PKU_XOM));

        let tracker = SealedPkeyTracker::new();
        assert!(!tracker.can_free_key(0));
        assert!(!tracker.can_free_key(16));
        assert!(tracker.can_free_key(3));
        assert_eq!(tracker.seal_key(16), Err(LockdownVerdict::DenyEinval));
        assert_eq!(tracker.seal_key(3), Ok(()));
        assert!(tracker.is_key_sealed(3));
        assert!(!tracker.can_free_key(3));
    }

    #[test]
    fn combined_pinsyscalls_and_map_stack_gate() {
        let mut pins = PinSyscallsTable::<2>::empty();
        pins.add_rip_range(329, RipRange::new(0x4000, 0x10).unwrap())
            .unwrap();
        pins.enable().unwrap();
        pins.seal();

        let mut stacks = MapStackPolicy::<2>::empty();
        let stack = StackVma::new_with_flags(
            0x7000_0000,
            4 * PAGE_SIZE,
            1,
            StackKind::ThreadStack,
            MAP_STACK,
        )
        .unwrap();
        stacks.register_vma(stack).unwrap();
        stacks.enable_enforcement();

        // Authorized RIP + usable RSP -> Allow.
        assert_eq!(
            check_syscall_origin_and_stack(&pins, &stacks, 329, 0x4004, stack.usable_start() + 64),
            LockdownVerdict::Allow
        );
        // Unauthorized RIP takes precedence over guard-page RSP -> DenySigAbrt.
        assert_eq!(
            check_syscall_origin_and_stack(&pins, &stacks, 329, 0x9000, stack.base()),
            LockdownVerdict::DenySigAbrt
        );
        // Authorized RIP + guard-page RSP -> DenySigSegv.
        assert_eq!(
            check_syscall_origin_and_stack(&pins, &stacks, 329, 0x4004, stack.base()),
            LockdownVerdict::DenySigSegv
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_lockdown_latch_monotonic_or() {
        loom::model(|| {
            let latch = Arc::new(LockdownLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);

            let t1 = thread::spawn(move || {
                l1.enable(LOCKDOWN_PINSYSCALLS).unwrap();
                assert!(l1.is_enabled(LOCKDOWN_PINSYSCALLS));
            });
            let t2 = thread::spawn(move || {
                l2.enable(LOCKDOWN_PKU_XOM).unwrap();
                assert!(l2.is_enabled(LOCKDOWN_PKU_XOM));
            });

            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(latch.load(), LOCKDOWN_PINSYSCALLS | LOCKDOWN_PKU_XOM);
        });
    }

    #[test]
    fn loom_sealed_pkey_never_becomes_freeable() {
        loom::model(|| {
            let tracker = Arc::new(SealedPkeyTracker::new());
            let t1_ref = Arc::clone(&tracker);
            let t2_ref = Arc::clone(&tracker);

            let t1 = thread::spawn(move || {
                t1_ref.seal_key(4).unwrap();
                assert!(!t1_ref.can_free_key(4));
            });
            let t2 = thread::spawn(move || {
                let first = t2_ref.can_free_key(4);
                let second = t2_ref.can_free_key(4);
                // Once observed sealed (false), can never revert to freeable (true).
                assert!(!(!first && second));
            });

            t1.join().unwrap();
            t2.join().unwrap();
            assert!(!tracker.can_free_key(4));
        });
    }
}
