//! Deterministic multi-VM fault-campaign runner pairing [`TmrVmOracle`] with
//! [`WcetEvaluator`].

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicUsize, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::oracle::{OracleFrameVerdict, TmrVmOracle, VmFaultInjection};
use crate::wcet::{WcetBudget, WcetEvaluator, WcetVerdict};

/// Maximum number of cases stored in one fixed-capacity campaign report.
pub const MAX_CAMPAIGN_CASES: usize = 32;

/// One deterministic fault-injection + WCET verification test case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignCase {
    /// Stable identifier for reporting.
    pub case_id: u32,
    /// Whether the oracle must mask the injected fault(s) (`false` expects fail-safe).
    pub expect_masked: bool,
    /// Up to two fault injections applied in frame `0`.
    pub faults: [Option<VmFaultInjection>; 2],
    /// Baseline replica output value.
    pub base_value: i64,
    /// Timing samples measured for the scenario (ns).
    pub samples: [u64; 4],
    /// Number of valid entries in `samples` (`0..=4`).
    pub sample_count: u8,
    /// WCET budget enforced for the scenario.
    pub budget: WcetBudget,
}

/// Result recorded for one executed [`CampaignCase`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignCaseOutcome {
    /// Case identifier.
    pub case_id: u32,
    /// Whether the oracle verdict matched `expect_masked`.
    pub oracle_passed: bool,
    /// WCET compliance verdict.
    pub wcet_verdict: WcetVerdict,
    /// Whether the quorum latched `FailSafe`.
    pub fault_latched: bool,
}

/// Aggregate summary of a fault-campaign execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignReport {
    /// Total cases executed.
    pub cases_run: usize,
    /// Cases passing both oracle and WCET checks.
    pub cases_passed: usize,
    /// Cases failing either oracle or WCET checks.
    pub cases_failed: usize,
    /// Count of cases where the oracle produced a masked majority output.
    pub masked_faults: usize,
    /// Count of cases where the oracle latched `FailSafe`.
    pub failsafe_trips: usize,
}

impl CampaignReport {
    /// Returns `true` when at least one case ran and zero cases failed.
    #[inline]
    pub const fn all_passed(self) -> bool {
        self.cases_run > 0 && self.cases_failed == 0
    }
}

/// Pure-safe deterministic fault-campaign runner.
pub struct FaultCampaignRunner;

impl FaultCampaignRunner {
    /// Executes a slice of up to [`MAX_CAMPAIGN_CASES`] cases deterministically.
    pub fn run(cases: &[CampaignCase]) -> Option<CampaignReport> {
        if cases.is_empty() || cases.len() > MAX_CAMPAIGN_CASES {
            return None;
        }
        let mut report = CampaignReport {
            cases_run: 0,
            cases_passed: 0,
            cases_failed: 0,
            masked_faults: 0,
            failsafe_trips: 0,
        };
        for case in cases {
            let outcome = Self::run_case(*case);
            report.cases_run += 1;
            if outcome.fault_latched {
                report.failsafe_trips += 1;
            } else {
                report.masked_faults += 1;
            }
            if outcome.oracle_passed && outcome.wcet_verdict == WcetVerdict::WithinBound {
                report.cases_passed += 1;
            } else {
                report.cases_failed += 1;
            }
        }
        Some(report)
    }

    /// Executes one [`CampaignCase`] against a fresh [`TmrVmOracle`] and [`WcetEvaluator`].
    pub fn run_case(case: CampaignCase) -> CampaignCaseOutcome {
        let mut oracle = TmrVmOracle::new_strict();
        let verdict = oracle.step_tmr_frame(0, case.base_value, case.faults);
        let (fault_latched, oracle_passed) = match verdict {
            OracleFrameVerdict::Masked { value, .. } => {
                (false, case.expect_masked && value == case.base_value)
            }
            OracleFrameVerdict::FailSafeLatched => (true, !case.expect_masked),
            OracleFrameVerdict::EquivocationDefeated { .. } => (false, case.expect_masked),
        };
        let n = (case.sample_count as usize).min(case.samples.len());
        let wcet = WcetEvaluator::evaluate(case.budget, &case.samples[..n]);
        CampaignCaseOutcome {
            case_id: case.case_id,
            oracle_passed,
            wcet_verdict: wcet.verdict,
            fault_latched,
        }
    }
}

/// Lock-free single-winner work-claim counter for parallel campaign workers.
pub struct AtomicCampaignCounter {
    next: AtomicUsize,
}

impl AtomicCampaignCounter {
    /// Creates a counter starting at case index `0`.
    pub fn new() -> Self {
        Self {
            next: AtomicUsize::new(0),
        }
    }

    /// Atomically claims the next case index strictly below `limit`.
    pub fn claim_next_case(&self, limit: usize) -> Option<usize> {
        let mut cur = self.next.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match self
                .next
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(cur),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the number of claimed cases so far.
    pub fn claimed(&self) -> usize {
        self.next.load(Ordering::Acquire)
    }
}

impl Default for AtomicCampaignCounter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::oracle::VmFaultKind;

    fn budget() -> WcetBudget {
        WcetBudget {
            wcet_ns: 100,
            interference_margin_ns: 20,
            deadline_ns: 150,
            jitter_limit_ns: 10,
            min_samples: 2,
        }
    }

    #[test]
    fn campaign_runs_masked_and_failsafe_cases() {
        let cases = [
            CampaignCase {
                case_id: 1,
                expect_masked: true,
                faults: [
                    Some(VmFaultInjection {
                        vm_index: 2,
                        kind: VmFaultKind::Silent,
                        active_from_frame: 0,
                        active_until_frame: 0,
                    }),
                    None,
                ],
                base_value: 77,
                samples: [100, 105, 0, 0],
                sample_count: 2,
                budget: budget(),
            },
            CampaignCase {
                case_id: 2,
                expect_masked: false,
                faults: [
                    Some(VmFaultInjection {
                        vm_index: 0,
                        kind: VmFaultKind::BitFlip { mask: 1 },
                        active_from_frame: 0,
                        active_until_frame: 0,
                    }),
                    Some(VmFaultInjection {
                        vm_index: 1,
                        kind: VmFaultKind::Crash,
                        active_from_frame: 0,
                        active_until_frame: 0,
                    }),
                ],
                base_value: 77,
                samples: [110, 112, 0, 0],
                sample_count: 2,
                budget: budget(),
            },
        ];
        let report = FaultCampaignRunner::run(&cases).unwrap();
        assert!(report.all_passed());
        assert_eq!(report.cases_run, 2);
        assert_eq!(report.masked_faults, 1);
        assert_eq!(report.failsafe_trips, 1);
    }
}
