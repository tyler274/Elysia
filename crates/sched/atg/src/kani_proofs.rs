//! Zero-`kani::assume` bounded model-checking proofs for `atg`.
//!
//! Full unbounded algebraic theorems over `int`/`nat` (`orient` antisymmetry,
//! translation invariance, mean-width interval enclosure, Euclidean 2D CN
//! inequality, and cut submodularity/subadditivity) are proved in Verus at
//! `formal/verus/atg_geometry_invariants.rs`. These harnesses verify the
//! concrete Rust implementation (overflow/bounds safety, fail-closed error
//! handling, and exact finite-instance checks) without `kani::assume`.

use crate::cat0::check_cn_inequality;
use crate::convex_hull::{MAX_COORD, Point2D, isqrt_u128, orient};
use crate::cut_rank::{
    cut_rank_gf2, cut_weight_weighted, validate_gf2_adjacency, verify_cut_rank_bound,
    verify_subadditivity, verify_submodularity,
};
use crate::error_bound::TwoErrorBound;

#[kani::proof]
fn kani_two_error_bound_algebra_sound() {
    let a_stat: u64 = kani::any();
    let a_app: u64 = kani::any();
    let b_stat: u64 = kani::any();
    let b_app: u64 = kani::any();
    let budget: u64 = kani::any();

    let a = TwoErrorBound::<16>::new(a_stat, a_app).unwrap();
    let b = TwoErrorBound::<16>::new(b_stat, b_app).unwrap();

    // Commutativity and monotonicity of checked addition.
    assert_eq!(a.add(b), b.add(a));
    if let Some(s) = a.add(b) {
        assert!(s.dominates(a));
        assert!(s.dominates(b));
    }

    // Fail-closed budget test.
    if a.total().is_none() {
        assert!(a.exceeds_budget(budget));
    } else {
        assert_eq!(a.exceeds_budget(budget), a.total().unwrap() > budget);
    }

    // Parallel composition never exceeds sequential addition.
    if let (Some(p), Some(s)) = (a.compose_parallel(b), a.add(b)) {
        assert!(s.dominates(p));
    }
}

#[kani::proof]
fn kani_point2d_validate_and_extreme_orient_no_overflow() {
    let x: i64 = kani::any();
    let y: i64 = kani::any();
    let p = Point2D { x, y };
    let in_bounds = (-MAX_COORD..=MAX_COORD).contains(&x) && (-MAX_COORD..=MAX_COORD).contains(&y);
    assert_eq!(p.validate().is_ok(), in_bounds);

    // Extreme +/-MAX_COORD triangle stays strictly overflow-free in i128.
    let lo = Point2D {
        x: -MAX_COORD,
        y: -MAX_COORD,
    };
    let hi_x = Point2D {
        x: MAX_COORD,
        y: -MAX_COORD,
    };
    let hi_y = Point2D {
        x: -MAX_COORD,
        y: MAX_COORD,
    };
    let ab = orient(lo, hi_x, hi_y);
    let ba = orient(lo, hi_y, hi_x);
    assert_eq!(ab, -ba);
    assert!(ab > 0);
    assert_eq!(orient(lo, hi_x, hi_x), 0);
    assert!(lo.dist_sq(hi_x) > 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_isqrt_u128_small_domain_exact() {
    // Exhaustive over 0..=255 (keeps CBMC free of wide symbolic 128-bit div).
    let x: u8 = kani::any();
    let n = u128::from(x);
    let r = isqrt_u128(n);
    assert!(r * r <= n);
    assert!((r + 1) * (r + 1) > n);
}

#[kani::proof]
fn kani_cn_inequality_checked_and_fail_closed() {
    let d_ab = u128::from(kani::any::<u64>());
    let d_ac = u128::from(kani::any::<u64>());
    let d_bc = u128::from(kani::any::<u64>());
    let d_am = u128::from(kani::any::<u64>());

    let holds = check_cn_inequality(d_ab, d_ac, d_bc, d_am);
    let lhs = d_am.checked_mul(4).and_then(|v| v.checked_add(d_bc));
    let rhs = d_ab.checked_add(d_ac).and_then(|v| v.checked_mul(2));
    match (lhs, rhs) {
        (Some(l), Some(r)) => assert_eq!(holds, l <= r),
        _ => assert!(!holds),
    }

    // Overflowing inputs fail closed.
    assert!(!check_cn_inequality(u128::MAX, 1, 0, 0));
    assert!(!check_cn_inequality(0, 0, 0, u128::MAX));
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_cut_weight_and_gf2_2node_symmetric_submodular() {
    // Symbolic weighted 3-node undirected graph with bounded non-negative edges.
    // Using u16 (0..=65535) keeps CBMC verification fast while checking the
    // full symmetric/submodular/subadditive weighted-cut algebra.
    let w01 = u64::from(kani::any::<u16>());
    let w02 = u64::from(kani::any::<u16>());
    let w12 = u64::from(kani::any::<u16>());
    let weights = [0, w01, w02, w01, 0, w12, w02, w12, 0];

    let a = u64::from(kani::any::<u8>() & 0x07);
    let b = u64::from(kani::any::<u8>() & 0x07);
    let wa = cut_weight_weighted(&weights, 3, a).unwrap();
    let wa_comp = cut_weight_weighted(&weights, 3, (!a) & 0x07).unwrap();
    assert_eq!(wa, wa_comp);

    let wb = cut_weight_weighted(&weights, 3, b).unwrap();
    let wu = cut_weight_weighted(&weights, 3, a | b).unwrap();
    let wi = cut_weight_weighted(&weights, 3, a & b).unwrap();
    assert!(verify_submodularity(wa, wb, wu, wi));
    assert!(verify_subadditivity(wa, wb, wu));

    // Exact GF(2) validation and cut-rank symmetry over both simple 2-node graphs.
    let edge: bool = kani::any();
    let adj = if edge { [0b10u64, 0b01] } else { [0u64, 0] };
    assert!(validate_gf2_adjacency(&adj, 2).is_ok());
    let s = u64::from(kani::any::<u8>() & 0x03);
    let r_s = cut_rank_gf2(&adj, 2, s).unwrap();
    let r_c = cut_rank_gf2(&adj, 2, (!s) & 0x03).unwrap();
    assert_eq!(r_s, r_c);
    assert!(verify_cut_rank_bound(&adj, 2, s, 1).is_ok());

    // Self-loop and asymmetry fail closed.
    assert!(validate_gf2_adjacency(&[0b01u64], 1).is_err());
    assert!(validate_gf2_adjacency(&[0b10u64, 0], 2).is_err());
}

// --- Non-vacuous inhabitation witnesses & falsification proofs (DAB-734) ---

#[kani::proof]
fn kani_witness_parallel_strictly_tighter_than_sequential() {
    let a = TwoErrorBound::<16>::new(10, 3).unwrap();
    let b = TwoErrorBound::<16>::new(7, 5).unwrap();
    let seq = a.add(b).unwrap();
    let par = a.compose_parallel(b).unwrap();
    assert!(seq.dominates(par));
    assert!(par.eps_stat() < seq.eps_stat());
    assert_eq!(par.eps_approx(), seq.eps_approx());
    // Falsification: parallel bound must NOT claim to dominate sequential bound here.
    assert!(!par.dominates(seq));
}

#[kani::proof]
fn kani_witness_cn_inequality_accepts_and_rejects() {
    let a = Point2D { x: 0, y: 100 };
    let b = Point2D { x: -50, y: 0 };
    let c = Point2D { x: 50, y: 0 };
    let m = Point2D { x: 0, y: 0 };
    assert!(check_cn_inequality(
        a.dist_sq(b),
        a.dist_sq(c),
        b.dist_sq(c),
        a.dist_sq(m),
    ));
    // Non-vacuity: predicate is not tautologically true.
    assert!(!check_cn_inequality(100, 100, 400, 100));
    // Falsification: dropping subadditivity allows invalid cut-rank budget bound.
    assert!(!verify_subadditivity(1, 1, 3));
    assert!(verify_subadditivity(1, 1, 2));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_witness_cut_rank_gf2_distinguishes_graphs_and_rejects_bad() {
    // K4 has rank 1 on non-trivial cut {0, 2}; P4 has rank 2.
    let k4 = [0b1110u64, 0b1101, 0b1011, 0b0111];
    let p4 = [0b0010u64, 0b0101, 0b1010, 0b0100];
    let rk_k4 = cut_rank_gf2(&k4, 4, 0b0101).unwrap();
    let rk_p4 = cut_rank_gf2(&p4, 4, 0b0101).unwrap();
    assert_eq!(rk_k4, 1);
    assert_eq!(rk_p4, 2);
    assert!(verify_cut_rank_bound(&k4, 4, 0b0101, 1).is_ok());
    assert!(verify_cut_rank_bound(&p4, 4, 0b0101, 1).is_err());
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_witness_convex_hull_and_mean_width_bracket_sound() {
    use crate::convex_hull::{Hull2D, convex_hull, verify_convex_hull};

    let pts = [
        Point2D { x: 0, y: 0 },
        Point2D { x: 3, y: 0 },
        Point2D { x: 0, y: 4 },
    ];
    let hull: Hull2D<4> = convex_hull(&pts).unwrap();
    assert_eq!(hull.len(), 3);
    assert!(verify_convex_hull(&hull, &pts).is_ok());

    // Symbolic orient antisymmetry witness (zero insertion-sort loop blowup in CBMC).
    let x: i64 = i64::from(kani::any::<u8>()) + 1;
    let y: i64 = i64::from(kani::any::<u8>()) + 1;
    let o = Point2D { x: 0, y: 0 };
    let a = Point2D { x, y: 0 };
    let b = Point2D { x: 0, y };
    assert!(orient(o, a, b) > 0);
    assert!(orient(o, b, a) < 0);
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_witness_tree_metric_distance_and_barycenter_nonvacuous() {
    use crate::cat0::TreeMetric;

    let tree = TreeMetric::<4>::from_parents(&[(None, 0), (Some(0), 10), (Some(0), 10)]).unwrap();
    assert_eq!(tree.distance(1, 2), Ok(20));
    assert_eq!(tree.distance(1, 0), Ok(10));
    let (center, obj) = tree.barycenter(&[0, 1, 1]).unwrap();
    assert_eq!(center, 0);
    assert_eq!(obj, 200);
    // Falsification: forward parent link violates acyclicity invariant and fails closed.
    assert!(TreeMetric::<4>::from_parents(&[(None, 0), (Some(2), 1), (Some(1), 1)]).is_err());
}

#[kani::proof]
fn kani_tensor_eval_mean_width_price_monotone_and_checked() {
    use crate::tensor_eval::mean_width_price;

    // Bounded symbolic u16 domain avoids wide 128-bit SAT multiplier blowup;
    // unbounded monotonicity is proved in Verus (w70c_tensor_geom_eval_invariants.rs).
    let w_lo = u64::from(kani::any::<u16>());
    let w_hi = u64::from(kani::any::<u16>());
    let rate = u64::from(kani::any::<u16>());
    let res = mean_width_price(w_lo, w_hi, rate);
    if w_lo > w_hi {
        assert_eq!(res, Err(crate::AtgError::VerificationFailed));
    } else if let Ok(p) = res {
        let prod = (w_hi as u128).checked_mul(rate as u128).unwrap();
        let expected = prod.checked_add((1u128 << 16) - 1).unwrap() >> 16;
        assert_eq!(p as u128, expected);
    }
    // Extreme overflow boundary fails closed.
    assert_eq!(
        mean_width_price(0, u64::MAX, u64::MAX),
        Err(crate::AtgError::Overflow)
    );
}

#[kani::proof]
fn kani_tensor_eval_cut_rank_bound_sound() {
    use crate::tensor_eval::cut_rank_bound;

    let left: usize = kani::any();
    let right: usize = kani::any();
    let rank: usize = kani::any();
    let budget: usize = kani::any();
    let alg_max = if left < right { left } else { right };
    let res = cut_rank_bound(left, right, rank, budget);
    if rank <= alg_max && rank <= budget {
        assert_eq!(res, Ok(rank));
    } else {
        assert_eq!(res, Err(crate::AtgError::VerificationFailed));
    }
}

#[kani::proof]
fn kani_tensor_eval_cat0_placement_cost_monotone_and_checked() {
    use crate::tensor_eval::cat0_placement_cost;

    // Bounded symbolic u8 domain avoids 4x wide 128-bit SAT multiplier blowup;
    // unbounded monotonicity is proved in Verus (w70c_tensor_geom_eval_invariants.rs).
    let d1 = u128::from(kani::any::<u8>());
    let d2 = u128::from(kani::any::<u8>());
    let rk = usize::from(kani::any::<u8>());
    let w_d = u64::from(kani::any::<u8>());
    let w_c = u64::from(kani::any::<u8>());
    if let (Ok(c1), Ok(c2)) = (
        cat0_placement_cost(d1, rk, w_d, w_c),
        cat0_placement_cost(d2, rk, w_d, w_c),
    ) {
        if d1 <= d2 {
            assert!(c1 <= c2);
        } else {
            assert!(c1 >= c2);
        }
    }
    // Extreme overflow boundary fails closed.
    assert_eq!(
        cat0_placement_cost(u128::MAX, 0, 2, 0),
        Err(crate::AtgError::Overflow)
    );
}
