//! Pure-safe `#![no_std]` fixed-point Euclidean/arithmetic tensor-geometry
//! evaluators for bounded scheduling, verification, and R&D evaluation
//! (`DAB-551`).
//!
//! All functions use checked integer / Q16.16 fixed-point arithmetic (zero
//! floating point, zero `unsafe`, zero heap allocation) and fail closed on
//! overflow or violated algebraic invariants.

use super::AtgError;
use super::convex_hull::{Hull2D, MeanWidthBounds, Q16_SHIFT, mean_width_bounds};

/// Computes the conservative Q16.16 upper-envelope mean-width price:
/// `ceil((w_hi_q16 * unit_rate_q16) / 2^16)`.
///
/// Rejects inverted brackets (`w_lo_q16 > w_hi_q16`) with
/// [`AtgError::VerificationFailed`] and arithmetic overflow with
/// [`AtgError::Overflow`].
#[inline]
pub const fn mean_width_price(
    w_lo_q16: u64,
    w_hi_q16: u64,
    unit_rate_q16: u64,
) -> Result<u64, AtgError> {
    if w_lo_q16 > w_hi_q16 {
        return Err(AtgError::VerificationFailed);
    }
    let prod = match (w_hi_q16 as u128).checked_mul(unit_rate_q16 as u128) {
        Some(v) => v,
        None => return Err(AtgError::Overflow),
    };
    let scale = 1u128 << Q16_SHIFT;
    let rounded_up = match prod.checked_add(scale - 1) {
        Some(v) => v >> Q16_SHIFT,
        None => return Err(AtgError::Overflow),
    };
    if rounded_up > u64::MAX as u128 {
        return Err(AtgError::Overflow);
    }
    Ok(rounded_up as u64)
}

/// Evaluates [`mean_width_bounds`] on a verified 2D convex hull and prices its
/// upper envelope with [`mean_width_price`].
pub fn evaluate_mean_width_price_from_hull<const N: usize>(
    hull: &Hull2D<N>,
    unit_rate_q16: u64,
) -> Result<(MeanWidthBounds, u64), AtgError> {
    let bounds = mean_width_bounds(hull)?;
    let w_lo = u64::try_from(bounds.mean_width_lo_q16).map_err(|_| AtgError::Overflow)?;
    let w_hi = u64::try_from(bounds.mean_width_hi_q16).map_err(|_| AtgError::Overflow)?;
    let price = mean_width_price(w_lo, w_hi, unit_rate_q16)?;
    Ok((bounds, price))
}

/// Validates and returns a certified cut-rank upper bound for a bipartition
/// `(left_nodes, right_nodes)`.
///
/// Enforces both the algebraic ceiling `edge_rank <= min(left_nodes, right_nodes)`
/// and the caller's interference budget `edge_rank <= max_budget`. Fails closed
/// with [`AtgError::VerificationFailed`] if either condition is violated.
#[inline]
pub const fn cut_rank_bound(
    left_nodes: usize,
    right_nodes: usize,
    edge_rank: usize,
    max_budget: usize,
) -> Result<usize, AtgError> {
    let algebraic_max = if left_nodes < right_nodes {
        left_nodes
    } else {
        right_nodes
    };
    if edge_rank > algebraic_max || edge_rank > max_budget {
        return Err(AtgError::VerificationFailed);
    }
    Ok(edge_rank)
}

/// Computes the exact checked Q16.16 composite CAT(0) placement cost combining
/// squared topological distance and `GF(2)` cut-rank interference penalty:
///
/// `cost_q16 = site_dist_sq * weight_dist_q16 + interference_rank * weight_cut_q16`.
///
/// Both terms share Q16.16 fixed-point units (lossless, zero rounding drift).
/// Strictly monotone in `site_dist_sq` and `interference_rank`; fails closed
/// with [`AtgError::Overflow`] if any intermediate or final value overflows.
#[inline]
pub const fn cat0_placement_cost(
    site_dist_sq: u128,
    interference_rank: usize,
    weight_dist_q16: u64,
    weight_cut_q16: u64,
) -> Result<u64, AtgError> {
    let dist_term = match site_dist_sq.checked_mul(weight_dist_q16 as u128) {
        Some(v) => v,
        None => return Err(AtgError::Overflow),
    };
    let cut_term = match (interference_rank as u128).checked_mul(weight_cut_q16 as u128) {
        Some(v) => v,
        None => return Err(AtgError::Overflow),
    };
    let total = match dist_term.checked_add(cut_term) {
        Some(v) => v,
        None => return Err(AtgError::Overflow),
    };
    if total > u64::MAX as u128 {
        return Err(AtgError::Overflow);
    }
    Ok(total as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convex_hull::{Point2D, convex_hull};

    #[test]
    fn mean_width_price_exact_rounding_and_validation() {
        const ONE_Q16: u64 = 1u64 << 16;
        assert_eq!(
            mean_width_price(10 * ONE_Q16, 20 * ONE_Q16, ONE_Q16),
            Ok(20 * ONE_Q16)
        );
        assert_eq!(mean_width_price(0, 1, 1), Ok(1));
        assert_eq!(mean_width_price(0, 0, ONE_Q16), Ok(0));
        assert_eq!(
            mean_width_price(100, 99, ONE_Q16),
            Err(AtgError::VerificationFailed)
        );
        assert_eq!(
            mean_width_price(0, u64::MAX, u64::MAX),
            Err(AtgError::Overflow)
        );

        let sq = [
            Point2D { x: 0, y: 0 },
            Point2D { x: 100, y: 0 },
            Point2D { x: 100, y: 100 },
            Point2D { x: 0, y: 100 },
        ];
        let hull = convex_hull::<8>(&sq).unwrap();
        let (bounds, price) = evaluate_mean_width_price_from_hull(&hull, ONE_Q16).unwrap();
        assert_eq!(price, bounds.mean_width_hi_q16 as u64);
    }

    #[test]
    fn cut_rank_bound_enforces_algebraic_and_budget_caps() {
        assert_eq!(cut_rank_bound(4, 8, 3, 4), Ok(3));
        assert_eq!(cut_rank_bound(4, 8, 4, 4), Ok(4));
        assert_eq!(
            cut_rank_bound(4, 8, 5, 10),
            Err(AtgError::VerificationFailed)
        );
        assert_eq!(
            cut_rank_bound(4, 8, 3, 2),
            Err(AtgError::VerificationFailed)
        );
        assert_eq!(cut_rank_bound(0, 8, 0, 0), Ok(0));
        assert_eq!(
            cut_rank_bound(0, 8, 1, 8),
            Err(AtgError::VerificationFailed)
        );
    }

    #[test]
    fn cat0_placement_cost_monotone_and_overflow_safe() {
        const ONE_Q16: u64 = 1u64 << 16;
        let base = cat0_placement_cost(16, 1, ONE_Q16, 10 * ONE_Q16).unwrap();
        let farther = cat0_placement_cost(25, 1, ONE_Q16, 10 * ONE_Q16).unwrap();
        let noisier = cat0_placement_cost(16, 2, ONE_Q16, 10 * ONE_Q16).unwrap();
        assert_eq!(base, 26 * ONE_Q16);
        assert!(farther > base);
        assert!(noisier > base);
        assert_eq!(
            cat0_placement_cost(u128::MAX, 0, 2, 0),
            Err(AtgError::Overflow)
        );
        assert_eq!(
            cat0_placement_cost(0, usize::MAX, 0, u64::MAX),
            Err(AtgError::Overflow)
        );
    }
}
