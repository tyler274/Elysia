//! Atomic hard-RT determinism lock coordinator bridging [`RtDeterminismLock`]
//! with [`ScxFirmwareHintGate`] (`DAB-536`, building on `#79`).
//!
//! Enforces:
//! 1. Single-winner monotonic lifecycle: `DET_LOCK_UNLOCKED -> DET_LOCK_ENGAGED -> DET_LOCK_SEALED`.
//! 2. Fixed-OPP pinning (`min_khz == max_khz && min_khz > 0`) before engagement.
//! 3. Permanent `HINT_RT_ISOLATED_BIT` latching across every isolated CPU in
//!    [`ScxFirmwareHintGate`] so concurrent `scx_bpf_cpuperf_hint_set` calls
//!    fail closed with `-EPERM`.
//! 4. HFI and thermal IRQ routing strictly disjoint from `rt_isolated_mask`.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::rt_asym_lock::{RtAsymLockError, RtDeterminismLock, mask_irqs_outside_rt};
use crate::scx_cpuperf::ScxCpuPerfError;
use crate::scx_hint_gate::ScxFirmwareHintGate;

/// Lock state: unlocked, normal DVFS and hint routing active.
pub const DET_LOCK_UNLOCKED: u8 = 0;
/// Lock state: engaged with fixed-OPP and HFI/thermal IRQ masking active.
pub const DET_LOCK_ENGAGED: u8 = 1;
/// Lock state: permanently sealed (absorbing terminal state).
pub const DET_LOCK_SEALED: u8 = 2;

/// Validated fixed-OPP engagement request for [`AtomicRtDetLock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedOppLockRequest {
    /// Bitmask of online logical CPUs.
    pub online_cpu_mask: u64,
    /// Bitmask of CPUs reserved for hard-RT execution.
    pub rt_isolated_mask: u64,
    /// Hardware OPP level identifier.
    pub pinned_opp_level: u32,
    /// Minimum requested frequency in kHz.
    pub min_khz: u32,
    /// Maximum requested frequency in kHz (must equal `min_khz`).
    pub max_khz: u32,
    /// Caller's requested HFI interrupt routing mask.
    pub requested_hfi_mask: u64,
    /// Caller's requested thermal interrupt routing mask.
    pub requested_thermal_mask: u64,
}

/// Validate a fixed-OPP lock request and construct the immutable
/// [`RtDeterminismLock`] snapshot, failing closed on non-fixed OPP or
/// invalid CPU masks.
pub const fn validate_fixed_opp_lock(
    req: FixedOppLockRequest,
) -> Result<RtDeterminismLock, RtAsymLockError> {
    if req.min_khz == 0 {
        return Err(RtAsymLockError::ZeroOppFrequency);
    }
    if req.min_khz > req.max_khz {
        return Err(RtAsymLockError::InvalidOppRange);
    }
    if req.min_khz != req.max_khz {
        return Err(RtAsymLockError::NotFixedOpp);
    }
    RtDeterminismLock::engage(
        req.online_cpu_mask,
        req.rt_isolated_mask,
        req.pinned_opp_level,
        req.min_khz,
        req.requested_hfi_mask,
        req.requested_thermal_mask,
    )
}

/// Lock-free coordinator for hard-RT determinism locking and permanent
/// `sched_ext` firmware-hint isolation latching.
pub struct AtomicRtDetLock {
    state: AtomicU8,
    rt_isolated_mask: u64,
}

impl AtomicRtDetLock {
    /// Construct a new unlocked coordinator for `rt_isolated_mask`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new(rt_isolated_mask: u64) -> Self {
        Self {
            state: AtomicU8::new(DET_LOCK_UNLOCKED),
            rt_isolated_mask,
        }
    }

    /// Construct a new unlocked coordinator under Loom model checking.
    #[cfg(loom)]
    #[must_use]
    pub fn new(rt_isolated_mask: u64) -> Self {
        Self {
            state: AtomicU8::new(DET_LOCK_UNLOCKED),
            rt_isolated_mask,
        }
    }

    /// Read the current atomic lifecycle state byte.
    #[must_use]
    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Configured hard-RT isolation mask.
    #[must_use]
    pub const fn rt_isolated_mask(&self) -> u64 {
        self.rt_isolated_mask
    }

    /// Atomically engage fixed-OPP locking and permanently latch every CPU in
    /// `req.rt_isolated_mask` inside `gate` so concurrent `scx_bpf_cpuperf`
    /// hints cannot disturb isolated RT cores.
    pub fn engage_and_latch_hints<const N: usize>(
        &self,
        gate: &ScxFirmwareHintGate<N>,
        req: FixedOppLockRequest,
    ) -> Result<RtDeterminismLock, RtAsymLockError> {
        if req.rt_isolated_mask != self.rt_isolated_mask {
            return Err(RtAsymLockError::RtCoreLocked);
        }
        let lock = validate_fixed_opp_lock(req)?;
        if self
            .state
            .compare_exchange(
                DET_LOCK_UNLOCKED,
                DET_LOCK_ENGAGED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(RtAsymLockError::RtCoreLocked);
        }
        let mut cpu = 0usize;
        while cpu < N && cpu < 64 {
            if ((req.rt_isolated_mask >> cpu) & 1) != 0 {
                let _ = gate.latch_rt_isolation(cpu);
            }
            cpu += 1;
        }
        Ok(lock)
    }

    /// Permanently seal an engaged lock (`DET_LOCK_ENGAGED -> DET_LOCK_SEALED`).
    #[must_use]
    pub fn seal(&self) -> bool {
        self.state
            .compare_exchange(
                DET_LOCK_ENGAGED,
                DET_LOCK_SEALED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Check whether an HFI or thermal IRQ may be delivered to `target_mask`.
    ///
    /// While engaged or sealed, any overlap with `rt_isolated_mask` fails
    /// closed with [`RtAsymLockError::RtCoreTargeted`].
    pub fn check_locked_hfi_delivery(&self, target_mask: u64) -> Result<(), RtAsymLockError> {
        if self.state() != DET_LOCK_UNLOCKED && (target_mask & self.rt_isolated_mask) != 0 {
            return Err(RtAsymLockError::RtCoreTargeted);
        }
        Ok(())
    }

    /// Compute the safe HFI IRQ mask with all isolated RT CPUs removed.
    #[must_use]
    pub const fn safe_hfi_mask(&self, requested_mask: u64, online_cpu_mask: u64) -> u64 {
        mask_irqs_outside_rt(requested_mask, self.rt_isolated_mask, online_cpu_mask)
    }

    /// Verify that a `ScxFirmwareHintGate` update on `cpu` is denied after lock.
    pub fn enforce_hint_denial<const N: usize>(
        &self,
        gate: &ScxFirmwareHintGate<N>,
        cpu: usize,
        target: u32,
    ) -> Result<(), ScxCpuPerfError> {
        if self.state() != DET_LOCK_UNLOCKED
            && cpu < 64
            && ((self.rt_isolated_mask >> cpu) & 1) != 0
        {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        gate.scx_bpf_cpuperf_hint_set(cpu, target, true, false)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn det_lock_engages_latches_hints_and_seals() {
        let gate: ScxFirmwareHintGate<4> = ScxFirmwareHintGate::new(0);
        let coord = AtomicRtDetLock::new(0b0100);
        let req = FixedOppLockRequest {
            online_cpu_mask: 0b1111,
            rt_isolated_mask: 0b0100,
            pinned_opp_level: 3,
            min_khz: 4_500_000,
            max_khz: 4_500_000,
            requested_hfi_mask: 0b1111,
            requested_thermal_mask: 0b1111,
        };
        let lock = coord.engage_and_latch_hints(&gate, req).expect("engage ok");
        assert_eq!(lock.hfi_irq_mask(), 0b1011);
        assert_eq!(lock.thermal_irq_mask(), 0b1011);
        assert_eq!(coord.state(), DET_LOCK_ENGAGED);

        // Concurrent/post-engage hint writes on RT CPU 2 are permanently denied.
        assert_eq!(
            gate.scx_bpf_cpuperf_hint_set(2, 512, true, false),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        // Non-RT CPU 0 remains adjustable.
        assert_eq!(gate.scx_bpf_cpuperf_hint_set(0, 768, true, false), Ok(()));
        // HFI delivery to RT CPU 2 fails closed.
        assert_eq!(
            coord.check_locked_hfi_delivery(0b0100),
            Err(RtAsymLockError::RtCoreTargeted)
        );
        assert_eq!(coord.check_locked_hfi_delivery(0b1001), Ok(()));
        // Re-engage rejected; seal is absorbing.
        assert_eq!(
            coord.engage_and_latch_hints(&gate, req),
            Err(RtAsymLockError::RtCoreLocked)
        );
        assert!(coord.seal());
        assert!(!coord.seal());
        assert_eq!(coord.state(), DET_LOCK_SEALED);
    }

    #[test]
    fn det_lock_rejects_non_fixed_opp() {
        let req = FixedOppLockRequest {
            online_cpu_mask: 0b1111,
            rt_isolated_mask: 0b0010,
            pinned_opp_level: 1,
            min_khz: 3_000_000,
            max_khz: 5_000_000,
            requested_hfi_mask: 0b1111,
            requested_thermal_mask: 0b1111,
        };
        assert_eq!(
            validate_fixed_opp_lock(req),
            Err(RtAsymLockError::NotFixedOpp)
        );
    }
}

#[cfg(all(test, loom))]
mod rt_det_lock_loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::*;

    #[test]
    fn loom_engage_single_winner_and_hint_isolation() {
        loom::model(|| {
            let coord = Arc::new(AtomicRtDetLock::new(0b01));
            let gate = Arc::new(ScxFirmwareHintGate::<1>::new(0));
            let req = FixedOppLockRequest {
                online_cpu_mask: 0b01,
                rt_isolated_mask: 0b01,
                pinned_opp_level: 2,
                min_khz: 4_000_000,
                max_khz: 4_000_000,
                requested_hfi_mask: 0b01,
                requested_thermal_mask: 0b01,
            };

            let c1 = Arc::clone(&coord);
            let g1 = Arc::clone(&gate);
            let c2 = Arc::clone(&coord);
            let g2 = Arc::clone(&gate);

            let t1 = thread::spawn(move || c1.engage_and_latch_hints(&g1, req).is_ok());
            let t2 = thread::spawn(move || c2.engage_and_latch_hints(&g2, req).is_ok());

            let w1 = t1.join().unwrap();
            let w2 = t2.join().unwrap();
            assert_ne!(w1, w2, "strictly one caller may engage the lock");
            assert_eq!(coord.state(), DET_LOCK_ENGAGED);
            assert_eq!(
                gate.scx_bpf_cpuperf_hint_set(0, 256, true, false),
                Err(ScxCpuPerfError::PermissionDenied)
            );
            assert!(coord.seal());
            assert!(!coord.seal());
            assert_eq!(coord.state(), DET_LOCK_SEALED);
        });
    }
}

#[cfg(kani)]
mod rt_det_lock_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fixed_opp_lock_enforces_equality_and_irq_disjointness() {
        let req = FixedOppLockRequest {
            online_cpu_mask: kani::any(),
            rt_isolated_mask: kani::any(),
            pinned_opp_level: kani::any(),
            min_khz: kani::any(),
            max_khz: kani::any(),
            requested_hfi_mask: kani::any(),
            requested_thermal_mask: kani::any(),
        };
        if let Ok(lock) = validate_fixed_opp_lock(req) {
            assert!(req.min_khz > 0);
            assert_eq!(req.min_khz, req.max_khz);
            assert!(req.rt_isolated_mask != 0);
            assert_eq!(req.rt_isolated_mask & !req.online_cpu_mask, 0);
            assert_eq!(lock.hfi_irq_mask() & req.rt_isolated_mask, 0);
            assert_eq!(lock.thermal_irq_mask() & req.rt_isolated_mask, 0);
        }
    }

    #[kani::proof]
    fn kani_safe_hfi_mask_never_targets_rt() {
        let rt_mask: u64 = kani::any();
        let req_mask: u64 = kani::any();
        let online_mask: u64 = kani::any();
        let coord = AtomicRtDetLock::new(rt_mask);
        let safe = coord.safe_hfi_mask(req_mask, online_mask);
        assert_eq!(safe & rt_mask, 0);
        assert_eq!(safe & !online_mask, 0);
    }
}
