//! Unified `schedutil` governor pipeline combining PELT utilization, FIE
//! frequency-invariant scaling, hierarchical `uclamp` clamping, `EPP` bias,
//! and lock-free atomic frequency publishing (`DAB-529`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU32, Ordering};

use crate::governors::SchedutilGovernor;
use crate::pelt::{SCHED_CAPACITY_SCALE, arch_scale_freq_capacity, scale_util_by_freq_inv};
use crate::uclamp::{EppHint, UclampRange, effective_uclamp_range};
use crate::{CpufreqError, PolicyLimits};

/// Maximum valid `uclamp` or utilization scale value (`SCHED_CAPACITY_SCALE`).
pub const UNIFIED_MAX_UTIL: u32 = 1024;
const _: () = {
    if UNIFIED_MAX_UTIL != SCHED_CAPACITY_SCALE {
        panic!("UNIFIED_MAX_UTIL must match SCHED_CAPACITY_SCALE");
    }
};

/// Complete input bundle for one unified `schedutil` evaluation step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedSchedutilInput {
    /// Raw PELT runnable utilization delta.
    pub raw_util: u32,
    /// CPU architectural capacity ceiling (`1..=SCHED_CAPACITY_SCALE`).
    pub cpu_max_cap: u32,
    /// Policy and hardware frequency limits.
    pub limits: PolicyLimits,
    /// Reference (nominal) frequency for FIE scaling in kHz.
    pub ref_freq_khz: u32,
    /// Current operating frequency for FIE scaling in kHz.
    pub cur_freq_khz: u32,
    /// Task-level `uclamp` range.
    pub task_uclamp: UclampRange,
    /// Cgroup v2 (`tg`) `uclamp` range.
    pub cgroup_uclamp: UclampRange,
    /// System-wide `uclamp` range.
    pub sys_uclamp: UclampRange,
    /// Energy Performance Preference hint (`EPP`).
    pub epp: EppHint,
    /// Whether `iowait` boost is currently active.
    pub iowait_active: bool,
    /// Elapsed PELT periods since last update.
    pub periods_elapsed: u64,
    /// Monotonic timestamp in nanoseconds.
    pub now_ns: u64,
}

/// Output summary produced by [`eval_unified_schedutil`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedSchedutilOutput {
    /// FIE-scaled utilization prior to `uclamp` clamping (`0..=1024`).
    pub fie_util: u32,
    /// Effective intersected `uclamp` range applied.
    pub effective_uclamp: UclampRange,
    /// Target frequency committed by `SchedutilGovernor`, if not rate-limited.
    pub target_freq_khz: Option<u32>,
    /// EPP-biased reference frequency inside `[limits.min_khz, limits.max_khz]`.
    pub epp_bias_khz: u32,
}

/// Evaluate one unified PELT/FIE/`uclamp`/`EPP` `schedutil` governor update.
///
/// Guarantees that `effective_uclamp` satisfies `min <= max <= 1024`,
/// `epp_bias_khz` lies within `[limits.min_khz, limits.max_khz]`, and any
/// emitted `target_freq_khz` lies within `[limits.min_khz, limits.max_khz]`.
pub fn eval_unified_schedutil(
    gov: &mut SchedutilGovernor,
    input: UnifiedSchedutilInput,
) -> Result<UnifiedSchedutilOutput, CpufreqError> {
    input.limits.validate()?;
    if input.cpu_max_cap == 0 || input.cpu_max_cap > UNIFIED_MAX_UTIL {
        return Err(CpufreqError::InvalidConfig);
    }
    let freq_scale = arch_scale_freq_capacity(input.cur_freq_khz, input.ref_freq_khz);
    let fie_raw = scale_util_by_freq_inv(input.raw_util as u64, freq_scale, input.cpu_max_cap);
    let fie_util = if fie_raw > UNIFIED_MAX_UTIL as u64 {
        UNIFIED_MAX_UTIL
    } else {
        fie_raw as u32
    };
    let eff = effective_uclamp_range(input.task_uclamp, input.cgroup_uclamp, input.sys_uclamp);
    let target_freq_khz = gov.update(
        input.now_ns,
        fie_util,
        eff,
        input.cpu_max_cap,
        input.limits,
        input.iowait_active,
        input.periods_elapsed,
    )?;
    let epp_bias_khz = input
        .epp
        .target_freq_khz(input.limits.min_khz, input.limits.max_khz);
    Ok(UnifiedSchedutilOutput {
        fie_util,
        effective_uclamp: eff,
        target_freq_khz,
        epp_bias_khz,
    })
}

/// Lock-free published frequency state for one cpufreq policy domain.
pub struct AtomicSchedutilState {
    cur_freq_khz: AtomicU32,
    update_seq: AtomicU32,
}

impl AtomicSchedutilState {
    /// Construct a new published state initialized to `initial_freq_khz`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(initial_freq_khz: u32) -> Self {
        Self {
            cur_freq_khz: AtomicU32::new(initial_freq_khz),
            update_seq: AtomicU32::new(0),
        }
    }

    /// Construct a new published state under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(initial_freq_khz: u32) -> Self {
        Self {
            cur_freq_khz: AtomicU32::new(initial_freq_khz),
            update_seq: AtomicU32::new(0),
        }
    }

    /// Publish a validated frequency strictly inside `[limits.min_khz, limits.max_khz]`
    /// and advance the monotonic sequence counter.
    pub fn publish_freq(&self, freq_khz: u32, limits: PolicyLimits) -> Result<u32, CpufreqError> {
        limits.validate()?;
        if freq_khz < limits.min_khz || freq_khz > limits.max_khz {
            return Err(CpufreqError::InvalidLimits);
        }
        self.cur_freq_khz.store(freq_khz, Ordering::Release);
        Ok(self
            .update_seq
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1))
    }

    /// Read `(cur_freq_khz, update_seq)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32) {
        let seq = self.update_seq.load(Ordering::Acquire);
        let freq = self.cur_freq_khz.load(Ordering::Acquire);
        (freq, seq)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn sample_limits() -> PolicyLimits {
        PolicyLimits {
            min_khz: 800_000,
            max_khz: 5_000_000,
            hw_min_khz: 800_000,
            hw_max_khz: 5_500_000,
        }
    }

    #[test]
    fn unified_schedutil_clamps_within_policy_and_uclamp() {
        let mut gov = SchedutilGovernor::new(100);
        let limits = sample_limits();
        let input = UnifiedSchedutilInput {
            raw_util: 600,
            cpu_max_cap: 1024,
            limits,
            ref_freq_khz: 4_000_000,
            cur_freq_khz: 2_000_000,
            task_uclamp: UclampRange::new(256, 768).unwrap(),
            cgroup_uclamp: UclampRange::new(0, 1024).unwrap(),
            sys_uclamp: UclampRange::new(0, 1024).unwrap(),
            epp: EppHint::BalancePerformance,
            iowait_active: false,
            periods_elapsed: 1,
            now_ns: 1_000_000,
        };
        let out = eval_unified_schedutil(&mut gov, input).expect("eval ok");
        assert!(out.fie_util <= UNIFIED_MAX_UTIL);
        assert!(out.effective_uclamp.min <= out.effective_uclamp.max);
        assert!(out.epp_bias_khz >= limits.min_khz && out.epp_bias_khz <= limits.max_khz);
        let freq = out.target_freq_khz.expect("initial update emitted");
        assert!(freq >= limits.min_khz && freq <= limits.max_khz);

        let st = AtomicSchedutilState::new(limits.min_khz);
        assert_eq!(st.publish_freq(freq, limits), Ok(1));
        assert_eq!(
            st.publish_freq(limits.max_khz + 1, limits),
            Err(CpufreqError::InvalidLimits)
        );
        assert_eq!(st.snapshot(), (freq, 1));
    }
}

#[cfg(all(test, loom))]
mod schedutil_loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::*;

    #[test]
    fn loom_publish_freq_monotonic_seq_and_bounds() {
        loom::model(|| {
            let limits = PolicyLimits {
                min_khz: 1_000_000,
                max_khz: 4_000_000,
                hw_min_khz: 1_000_000,
                hw_max_khz: 4_000_000,
            };
            let st = Arc::new(AtomicSchedutilState::new(1_000_000));
            let s1 = Arc::clone(&st);
            let s2 = Arc::clone(&st);

            let t1 = thread::spawn(move || s1.publish_freq(2_000_000, limits).unwrap());
            let t2 = thread::spawn(move || s2.publish_freq(3_000_000, limits).unwrap());

            let q1 = t1.join().unwrap();
            let q2 = t2.join().unwrap();
            assert_ne!(q1, q2);
            let (freq, seq) = st.snapshot();
            assert_eq!(seq, 2);
            assert!(freq == 2_000_000 || freq == 3_000_000);
        });
    }
}

#[cfg(kani)]
mod schedutil_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_publish_freq_rejects_out_of_bounds() {
        let min_khz: u32 = kani::any();
        let max_khz: u32 = kani::any();
        let freq: u32 = kani::any();
        let limits = PolicyLimits {
            min_khz,
            max_khz,
            hw_min_khz: min_khz,
            hw_max_khz: max_khz,
        };
        let st = AtomicSchedutilState::new(0);
        if st.publish_freq(freq, limits).is_ok() {
            assert!(max_khz > 0 && min_khz <= max_khz);
            assert!(freq >= min_khz && freq <= max_khz);
        }
    }
}
