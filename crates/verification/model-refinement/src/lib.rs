//! Pure-safe `#![no_std]` stateful model-to-implementation refinement framework.
//!
//! Defines a forward-simulation runner that drives an abstract specification
//! state machine (mirroring a Verus `tokenized_state_machine!` or `spec fn`
//! invariant in `formal/verus/*.rs`) alongside a production `#![no_std]`
//! implementation step-for-step, checking:
//! 1. Abstract specification invariants hold before and after every step.
//! 2. Implementation internal invariants hold before and after every step.
//! 3. Transition outcome parity (`Ok`/`Err` agreement) and observation
//!    refinement (`impl_state` refines `spec_state`) agree at every step.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Maximum number of trace steps accepted by a single bounded check.
pub const MAX_TRACE_STEPS: usize = 4096;

/// Failure mode reported when an implementation diverges from its abstract model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefinementError {
    /// Abstract model invariant failed at the given step index.
    ModelInvariantViolated {
        /// Zero-based step index (`0` denotes the initial state).
        step: usize,
    },
    /// Production implementation invariant failed at the given step index.
    ImplInvariantViolated {
        /// Zero-based step index (`0` denotes the initial state).
        step: usize,
    },
    /// Abstract model accepted a step that the implementation rejected, or vice versa.
    OutcomeMismatch {
        /// Zero-based step index.
        step: usize,
        /// Whether the abstract specification permitted the transition.
        model_ok: bool,
        /// Whether the production implementation accepted the transition.
        impl_ok: bool,
    },
    /// Both accepted (or rejected) the step, but the refinement relation failed.
    StateDivergence {
        /// Zero-based step index.
        step: usize,
    },
    /// Trace exceeded [`MAX_TRACE_STEPS`].
    TraceTooLong {
        /// Actual length of the supplied trace.
        len: usize,
    },
}

/// Summary counts produced by a passing refinement trace execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefinementStats {
    /// Total steps executed.
    pub steps: usize,
    /// Steps accepted by both model and implementation.
    pub accepted: usize,
    /// Steps rejected (fail-closed) by both model and implementation.
    pub rejected: usize,
}

/// Trait implemented by a coupled `(abstract_model, production_impl)` pair.
pub trait RefinementPair<Op> {
    /// Checks the abstract specification invariant alone.
    fn model_invariant(&self) -> bool;

    /// Checks the production implementation invariant alone.
    fn impl_invariant(&self) -> bool;

    /// Checks the simulation relation tying implementation state to abstract state.
    fn refines(&self) -> bool;

    /// Applies one operation to the abstract model and returns whether it succeeded.
    fn step_model(&mut self, op: &Op) -> bool;

    /// Applies the same operation to the production implementation and returns whether it succeeded.
    fn step_impl(&mut self, op: &Op) -> bool;
}

/// Executes a finite operation trace on `pair`, verifying invariant preservation,
/// outcome parity, and forward-simulation refinement at every step.
pub fn run_refinement_trace<Op, P: RefinementPair<Op>>(
    pair: &mut P,
    trace: &[Op],
) -> Result<RefinementStats, RefinementError> {
    if trace.len() > MAX_TRACE_STEPS {
        return Err(RefinementError::TraceTooLong { len: trace.len() });
    }
    if !pair.model_invariant() {
        return Err(RefinementError::ModelInvariantViolated { step: 0 });
    }
    if !pair.impl_invariant() {
        return Err(RefinementError::ImplInvariantViolated { step: 0 });
    }
    if !pair.refines() {
        return Err(RefinementError::StateDivergence { step: 0 });
    }

    let mut stats = RefinementStats::default();
    for (idx, op) in trace.iter().enumerate() {
        let step_num = idx + 1;
        let model_ok = pair.step_model(op);
        let impl_ok = pair.step_impl(op);
        if model_ok != impl_ok {
            return Err(RefinementError::OutcomeMismatch {
                step: step_num,
                model_ok,
                impl_ok,
            });
        }
        if !pair.model_invariant() {
            return Err(RefinementError::ModelInvariantViolated { step: step_num });
        }
        if !pair.impl_invariant() {
            return Err(RefinementError::ImplInvariantViolated { step: step_num });
        }
        if !pair.refines() {
            return Err(RefinementError::StateDivergence { step: step_num });
        }
        stats.steps += 1;
        if model_ok {
            stats.accepted += 1;
        } else {
            stats.rejected += 1;
        }
    }
    Ok(stats)
}

/// Helper verifying exact equality between a Verus spec constant value and a
/// production Rust constant value.
#[must_use]
pub const fn const_matches_u64(spec_val: u64, impl_val: u64) -> bool {
    spec_val == impl_val
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    struct CounterPair {
        spec: u8,
        imp: u8,
        cap: u8,
        break_impl: bool,
    }

    enum Op {
        Inc,
        Dec,
    }

    impl RefinementPair<Op> for CounterPair {
        fn model_invariant(&self) -> bool {
            self.spec <= self.cap
        }
        fn impl_invariant(&self) -> bool {
            self.imp <= self.cap
        }
        fn refines(&self) -> bool {
            self.spec == self.imp
        }
        fn step_model(&mut self, op: &Op) -> bool {
            match op {
                Op::Inc if self.spec < self.cap => {
                    self.spec += 1;
                    true
                }
                Op::Dec if self.spec > 0 => {
                    self.spec -= 1;
                    true
                }
                _ => false,
            }
        }
        fn step_impl(&mut self, op: &Op) -> bool {
            match op {
                Op::Inc if self.imp < self.cap => {
                    self.imp += if self.break_impl { 2 } else { 1 };
                    true
                }
                Op::Dec if self.imp > 0 => {
                    self.imp -= 1;
                    true
                }
                _ => false,
            }
        }
    }

    #[test]
    fn valid_trace_refines() {
        let mut pair = CounterPair {
            spec: 0,
            imp: 0,
            cap: 2,
            break_impl: false,
        };
        let trace = [Op::Dec, Op::Inc, Op::Inc, Op::Inc, Op::Dec];
        let stats = run_refinement_trace(&mut pair, &trace).expect("trace refines");
        assert_eq!(
            stats,
            RefinementStats {
                steps: 5,
                accepted: 3,
                rejected: 2,
            }
        );
    }

    #[test]
    fn detects_divergence() {
        let mut pair = CounterPair {
            spec: 0,
            imp: 0,
            cap: 2,
            break_impl: true,
        };
        let err = run_refinement_trace(&mut pair, &[Op::Inc]).unwrap_err();
        assert_eq!(err, RefinementError::StateDivergence { step: 1 });
    }
}
