//! AMC 20-193 deterministic WCET bound evaluator.
//!
//! Validates observed execution samples against declared WCET, interference
//! margin, deadline, and peak-to-peak jitter budgets with overflow-checked
//! arithmetic and zero heap allocation.

/// Maximum number of timing samples accepted in one evaluation batch.
pub const MAX_WCET_SAMPLES: usize = 64;

/// Deterministic timing budget for one partition or replica task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WcetBudget {
    /// Standalone worst-case execution time budget (ns).
    pub wcet_ns: u64,
    /// Additional AMC 20-193 cross-core interference margin (ns).
    pub interference_margin_ns: u64,
    /// Hard frame deadline (ns).
    pub deadline_ns: u64,
    /// Maximum tolerated `max_ns - min_ns` jitter across the sample batch (ns).
    pub jitter_limit_ns: u64,
    /// Minimum number of samples required for a valid evaluation (`>= 1`).
    pub min_samples: usize,
}

impl WcetBudget {
    /// Computes `wcet_ns + interference_margin_ns`, failing closed on overflow.
    #[inline]
    pub const fn total_bound_ns(self) -> Option<u64> {
        self.wcet_ns.checked_add(self.interference_margin_ns)
    }

    /// Validates budget sanity (`wcet_ns > 0`, `min_samples >= 1`, bound `<= deadline_ns`).
    pub const fn validate(self) -> Result<u64, WcetVerdict> {
        if self.wcet_ns == 0 || self.min_samples == 0 || self.min_samples > MAX_WCET_SAMPLES {
            return Err(WcetVerdict::InvalidBudget);
        }
        let Some(bound) = self.total_bound_ns() else {
            return Err(WcetVerdict::Overflow);
        };
        if bound > self.deadline_ns {
            return Err(WcetVerdict::DeadlineExceeded);
        }
        Ok(bound)
    }
}

/// Outcome of evaluating a timing sample batch against a [`WcetBudget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WcetVerdict {
    /// Every sample stayed within `wcet_ns + interference_margin_ns`, deadline, and jitter.
    WithinBound,
    /// At least one sample exceeded `wcet_ns` (and/or `wcet_ns + interference_margin_ns`).
    MarginBreached,
    /// At least one sample (or budget sum) exceeded `deadline_ns`.
    DeadlineExceeded,
    /// Observed `max_ns - min_ns` exceeded `jitter_limit_ns`.
    JitterExceeded,
    /// Fewer than `min_samples` samples were provided.
    InsufficientSamples,
    /// Budget parameters were invalid or sample count exceeded `MAX_WCET_SAMPLES`.
    InvalidBudget,
    /// Arithmetic overflow when computing `wcet_ns + interference_margin_ns`.
    Overflow,
}

/// Detailed result returned by [`WcetEvaluator::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WcetEvaluation {
    /// Number of samples inspected.
    pub sample_count: usize,
    /// Smallest observed sample (ns).
    pub min_ns: u64,
    /// Largest observed sample (ns).
    pub max_ns: u64,
    /// Observed peak-to-peak jitter (`max_ns - min_ns`, ns).
    pub observed_jitter_ns: u64,
    /// Remaining headroom below `deadline_ns` (ns).
    pub headroom_ns: u64,
    /// Combined `wcet_ns + interference_margin_ns` bound (ns).
    pub bound_ns: u64,
    /// Final compliance verdict.
    pub verdict: WcetVerdict,
}

/// Pure-safe AMC 20-193 WCET evaluator.
pub struct WcetEvaluator;

impl WcetEvaluator {
    /// Evaluates `samples` against `budget`, failing closed on any violation.
    pub fn evaluate(budget: WcetBudget, samples: &[u64]) -> WcetEvaluation {
        let bound_ns = match budget.validate() {
            Ok(b) => b,
            Err(verdict) => {
                return WcetEvaluation {
                    sample_count: samples.len(),
                    min_ns: 0,
                    max_ns: 0,
                    observed_jitter_ns: 0,
                    headroom_ns: 0,
                    bound_ns: 0,
                    verdict,
                };
            }
        };

        if samples.len() > MAX_WCET_SAMPLES {
            return WcetEvaluation {
                sample_count: samples.len(),
                min_ns: 0,
                max_ns: 0,
                observed_jitter_ns: 0,
                headroom_ns: 0,
                bound_ns,
                verdict: WcetVerdict::InvalidBudget,
            };
        }
        if samples.len() < budget.min_samples {
            return WcetEvaluation {
                sample_count: samples.len(),
                min_ns: 0,
                max_ns: 0,
                observed_jitter_ns: 0,
                headroom_ns: 0,
                bound_ns,
                verdict: WcetVerdict::InsufficientSamples,
            };
        }

        let mut min_ns = u64::MAX;
        let mut max_ns = 0u64;
        for &s in samples {
            if s < min_ns {
                min_ns = s;
            }
            if s > max_ns {
                max_ns = s;
            }
        }
        let observed_jitter_ns = max_ns.saturating_sub(min_ns);
        let headroom_ns = budget.deadline_ns.saturating_sub(max_ns);

        let verdict = if max_ns > budget.deadline_ns {
            WcetVerdict::DeadlineExceeded
        } else if max_ns > bound_ns {
            WcetVerdict::MarginBreached
        } else if observed_jitter_ns > budget.jitter_limit_ns {
            WcetVerdict::JitterExceeded
        } else {
            WcetVerdict::WithinBound
        };

        WcetEvaluation {
            sample_count: samples.len(),
            min_ns,
            max_ns,
            observed_jitter_ns,
            headroom_ns,
            bound_ns,
            verdict,
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn std_budget() -> WcetBudget {
        WcetBudget {
            wcet_ns: 400_000,
            interference_margin_ns: 50_000,
            deadline_ns: 500_000,
            jitter_limit_ns: 20_000,
            min_samples: 3,
        }
    }

    #[test]
    fn wcet_accepts_bounded_samples_and_computes_headroom() {
        let eval = WcetEvaluator::evaluate(std_budget(), &[410_000, 420_000, 425_000]);
        assert_eq!(eval.verdict, WcetVerdict::WithinBound);
        assert_eq!(eval.observed_jitter_ns, 15_000);
        assert_eq!(eval.headroom_ns, 75_000);
        assert_eq!(eval.bound_ns, 450_000);
    }

    #[test]
    fn wcet_rejects_margin_deadline_jitter_and_overflow() {
        assert_eq!(
            WcetEvaluator::evaluate(std_budget(), &[410_000, 460_000, 420_000]).verdict,
            WcetVerdict::MarginBreached
        );
        assert_eq!(
            WcetEvaluator::evaluate(std_budget(), &[410_000, 510_000, 420_000]).verdict,
            WcetVerdict::DeadlineExceeded
        );
        assert_eq!(
            WcetEvaluator::evaluate(std_budget(), &[400_000, 430_000, 410_000]).verdict,
            WcetVerdict::JitterExceeded
        );
        let overflow = WcetBudget {
            wcet_ns: u64::MAX,
            interference_margin_ns: 1,
            deadline_ns: u64::MAX,
            jitter_limit_ns: 100,
            min_samples: 1,
        };
        assert_eq!(
            WcetEvaluator::evaluate(overflow, &[10]).verdict,
            WcetVerdict::Overflow
        );
    }
}
