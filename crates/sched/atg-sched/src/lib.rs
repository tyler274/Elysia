//! Pure-safe `#![no_std]` ATG-assisted asymmetric scheduler and governor
//! integration for Elysia (`DAB-583`, Wave 20 Track `20N`).
//!
//! Combines:
//! - [`pricing`]: certified Q16.16 Cauchy mean-width cluster pricing over
//!   [`atg::convex_hull`] feeding advisory [`cpufreq::EppHint`].
//! - [`placement`]: `CAT(0)` barycenter locality scoring + `GF(2)` cut-rank
//!   spectral interference isolation integrated with [`asym_sched`].
//! - [`governor`]: [`atg::TwoErrorBound`] error-budgeted wrapper
//!   around [`cpufreq::SchedutilGovernor`] that fails closed to
//!   `limits.max_khz` whenever estimation error exceeds its certified budget.
//!
//! # Non-TCB Guardrail
//!
//! Unrefereed ATG preprints are never treated as trusted kernel axioms. Every
//! hull, barycenter, and cut-rank output is verified at runtime before use,
//! and ATG hints can never override hard affinity, `uclamp` bounds, or
//! `rt_isolated_cpu_mask` exclusion.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod eval;
pub mod governor;
pub mod placement;
pub mod pricing;

#[cfg(kani)]
mod kani_proofs;

pub use eval::{EvalWeights, PlacementComparison, compare_greedy_vs_atg};
pub use governor::{AtgGovernorConfig, AtgGovernorDecision, AtgGovernorState, ERROR_Q_SHIFT};
pub use placement::{
    AtgPlacementDecision, CandidateSite, InterferenceScore, MAX_PLACEMENT_CANDIDATES,
    score_interference_cut_rank, select_atg_cpu,
};
pub use pricing::{
    AtgPriceHint, MAX_PRICE_SAMPLES, PriceThresholds, epp_for_width_hi, price_cluster_envelope,
};

use atg::AtgError;
use cpufreq::CpufreqError;

/// Unified error returned by ATG-assisted scheduler/governor operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtgSchedError {
    /// Underlying checked ATG geometry or verifier failure.
    Atg(AtgError),
    /// Underlying cpufreq policy or governor validation failure.
    Cpufreq(CpufreqError),
    /// Candidate list was empty or contained no eligible non-RT core.
    NoEligibleCore,
    /// Candidate or site array exceeded a fixed compile-time capacity bound.
    CapacityExceeded,
    /// Threshold ordering was invalid (not non-decreasing).
    InvalidThresholds,
    /// Caller supplied mismatched array lengths (for example core positions).
    LengthMismatch,
}

impl From<AtgError> for AtgSchedError {
    #[inline]
    fn from(err: AtgError) -> Self {
        Self::Atg(err)
    }
}

impl From<CpufreqError> for AtgSchedError {
    #[inline]
    fn from(err: CpufreqError) -> Self {
        Self::Cpufreq(err)
    }
}
