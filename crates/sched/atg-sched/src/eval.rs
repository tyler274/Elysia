//! Deterministic comparison harness evaluating baseline greedy energy-only
//! placement against pure-safe fixed-point ATG geometry placement
//! (`DAB-551`).

use atg::{Point2D, cat0_placement_cost, cut_rank_bound};

use crate::AtgSchedError;
use crate::placement::CandidateSite;

/// Weight configuration (in Q16.16 fixed-point units) for comparing placement
/// strategies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalWeights {
    /// Weight applied to squared Euclidean/CAT(0) distance to the workload barycenter.
    pub dist_weight_q16: u64,
    /// Weight applied to `GF(2)` cut-rank interference penalty.
    pub cut_weight_q16: u64,
    /// Upper bound allowed by [`cut_rank_bound`] for each candidate.
    pub max_cut_budget: usize,
}

impl EvalWeights {
    /// Default balanced weights emphasizing interference avoidance alongside locality.
    pub const DEFAULT: Self = Self {
        dist_weight_q16: 1u64 << 16,
        cut_weight_q16: 64u64 << 16,
        max_cut_budget: 64,
    };
}

/// Summary of one deterministic placement comparison between greedy baseline
/// and geometry-aware ATG scoring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacementComparison {
    /// Winning CPU selected by baseline greedy energy-only placement.
    pub greedy_cpu: u16,
    /// Winning CPU selected by geometry-aware ATG placement.
    pub atg_cpu: u16,
    /// Composite Q16.16 cost of the greedy winner.
    pub greedy_cost_q16: u64,
    /// Composite Q16.16 cost of the ATG winner.
    pub atg_cost_q16: u64,
    /// True if either strategy violated `allowed` or `rt_isolated` exclusion.
    pub rt_violation: bool,
}

/// Compares baseline greedy energy-only placement (`delta_energy`) against
/// geometry-aware placement scored by [`atg::cat0_placement_cost`] and
/// [`atg::cut_rank_bound`].
///
/// Both strategies strictly exclude `rt_isolated` and `!allowed` cores prior
/// to scoring. Returns [`AtgSchedError::NoEligibleCore`] if none remain.
pub fn compare_greedy_vs_atg(
    target_site: Point2D,
    candidates: &[CandidateSite],
    weights: EvalWeights,
) -> Result<PlacementComparison, AtgSchedError> {
    if candidates.is_empty() {
        return Err(AtgSchedError::NoEligibleCore);
    }
    target_site.validate()?;

    let mut greedy_best: Option<(usize, u64)> = None;
    let mut atg_best: Option<(usize, u64)> = None;
    let mut costs = [0u64; crate::placement::MAX_PLACEMENT_CANDIDATES];
    if candidates.len() > crate::placement::MAX_PLACEMENT_CANDIDATES {
        return Err(AtgSchedError::CapacityExceeded);
    }

    let n = candidates.len();
    for (i, entry) in candidates.iter().enumerate() {
        if !(entry.candidate.allowed && entry.candidate.core.is_eligible_for_fair()) {
            continue;
        }
        entry.position.validate()?;
        let dist_sq = entry.position.dist_sq(target_site);
        let rk = usize::try_from(entry.interference_penalty)
            .map_err(|_| AtgSchedError::CapacityExceeded)?;
        let validated_rk = cut_rank_bound(n, n, rk, weights.max_cut_budget)?;
        let geom_cost = cat0_placement_cost(
            dist_sq,
            validated_rk,
            weights.dist_weight_q16,
            weights.cut_weight_q16,
        )?;
        costs[i] = geom_cost;

        let energy = entry.candidate.delta_energy;
        match greedy_best {
            None => greedy_best = Some((i, energy)),
            Some((_, best_e)) if energy < best_e => greedy_best = Some((i, energy)),
            _ => {}
        }
        match atg_best {
            None => atg_best = Some((i, geom_cost)),
            Some((_, best_c)) if geom_cost < best_c => atg_best = Some((i, geom_cost)),
            _ => {}
        }
    }

    let Some((gi, _)) = greedy_best else {
        return Err(AtgSchedError::NoEligibleCore);
    };
    let Some((ai, atg_cost)) = atg_best else {
        return Err(AtgSchedError::NoEligibleCore);
    };
    let g_entry = candidates[gi];
    let a_entry = candidates[ai];
    let rt_violation = !(g_entry.candidate.allowed
        && g_entry.candidate.core.is_eligible_for_fair())
        || !(a_entry.candidate.allowed && a_entry.candidate.core.is_eligible_for_fair());

    Ok(PlacementComparison {
        greedy_cpu: g_entry.candidate.core.cpu_id,
        atg_cpu: a_entry.candidate.core.cpu_id,
        greedy_cost_q16: costs[gi],
        atg_cost_q16: atg_cost,
        rt_violation,
    })
}
