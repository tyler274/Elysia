//! Direct Verus-to-crate refinement proofs binding production
//! `crates/libkernel-atg` functions via `#[path]`, alongside unbounded
//! geometric and submodularity lemmas.
//!
//! Zero `assume`, zero `admit`, zero `external_body`, zero stubs.

use vstd::prelude::*;

#[path = "../../crates/libkernel-atg/src/lib.rs"]
pub mod atg;

verus! {

/// Two-component non-negative error bound matching `libkernel_atg::TwoErrorBound`.
pub struct SpecErrorBound {
    pub eps_stat: nat,
    pub eps_approx: nat,
}

pub open spec fn spec_bound_total(b: SpecErrorBound) -> nat {
    b.eps_stat + b.eps_approx
}

pub open spec fn spec_bound_add(a: SpecErrorBound, b: SpecErrorBound) -> SpecErrorBound {
    SpecErrorBound {
        eps_stat: a.eps_stat + b.eps_stat,
        eps_approx: a.eps_approx + b.eps_approx,
    }
}

pub open spec fn spec_bound_parallel(a: SpecErrorBound, b: SpecErrorBound) -> SpecErrorBound {
    SpecErrorBound {
        eps_stat: if a.eps_stat >= b.eps_stat { a.eps_stat } else { b.eps_stat },
        eps_approx: a.eps_approx + b.eps_approx,
    }
}

pub open spec fn spec_bound_dominates(a: SpecErrorBound, b: SpecErrorBound) -> bool {
    a.eps_stat >= b.eps_stat && a.eps_approx >= b.eps_approx
}

/// Exact integer planar point matching `libkernel_atg::Point2D`.
pub struct SpecPoint2D {
    pub x: int,
    pub y: int,
}

/// Exact signed 2D cross product `(a - o) x (b - o)` matching `libkernel_atg::orient`.
pub open spec fn spec_orient(o: SpecPoint2D, a: SpecPoint2D, b: SpecPoint2D) -> int {
    (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)
}

pub open spec fn spec_dist_sq(p: SpecPoint2D, q: SpecPoint2D) -> int {
    let dx = p.x - q.x;
    let dy = p.y - q.y;
    dx * dx + dy * dy
}

/// Exact 4x-scaled Bruhat-Tits CAT(0) CN inequality matching `libkernel_atg::check_cn_inequality`.
pub open spec fn spec_cn_inequality(d_ab_sq: int, d_ac_sq: int, d_bc_sq: int, d_am_sq: int) -> bool {
    4 * d_am_sq + d_bc_sq <= 2 * d_ab_sq + 2 * d_ac_sq
}

/// Sequential error composition is commutative, associative, and monotone.
pub proof fn lemma_two_error_bound_monotone_comm_assoc(
    a: SpecErrorBound,
    b: SpecErrorBound,
    c: SpecErrorBound,
)
    ensures
        spec_bound_add(a, b) == spec_bound_add(b, a),
        spec_bound_add(spec_bound_add(a, b), c) == spec_bound_add(a, spec_bound_add(b, c)),
        spec_bound_dominates(spec_bound_add(a, b), a),
        spec_bound_dominates(spec_bound_add(a, b), b),
        spec_bound_total(spec_bound_add(a, b)) == spec_bound_total(a) + spec_bound_total(b),
{
}

/// Parallel error composition never exceeds sequential composition and dominates both `eps_stat`.
pub proof fn lemma_two_error_bound_parallel_le_sequential(a: SpecErrorBound, b: SpecErrorBound)
    ensures
        spec_bound_dominates(spec_bound_add(a, b), spec_bound_parallel(a, b)),
        spec_bound_total(spec_bound_parallel(a, b)) <= spec_bound_total(spec_bound_add(a, b)),
        spec_bound_parallel(a, b).eps_stat >= a.eps_stat,
        spec_bound_parallel(a, b).eps_stat >= b.eps_stat,
{
}

/// Exact orientation predicate is antisymmetric and vanishes on repeated points.
pub proof fn lemma_orient_antisymmetric_and_self_zero(
    o: SpecPoint2D,
    a: SpecPoint2D,
    b: SpecPoint2D,
)
    ensures
        spec_orient(o, a, b) == -spec_orient(o, b, a),
        spec_orient(o, a, a) == 0,
        spec_orient(o, o, a) == 0,
{
    assert((a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)
        == -((b.x - o.x) * (a.y - o.y) - (b.y - o.y) * (a.x - o.x))) by (nonlinear_arith);
    assert((a.x - o.x) * (a.y - o.y) - (a.y - o.y) * (a.x - o.x) == 0) by (nonlinear_arith);
}

/// Orientation is invariant under arbitrary integer translations.
pub proof fn lemma_orient_translation_invariant(
    o: SpecPoint2D,
    a: SpecPoint2D,
    b: SpecPoint2D,
    dx: int,
    dy: int,
)
    ensures
        spec_orient(
            SpecPoint2D { x: o.x + dx, y: o.y + dy },
            SpecPoint2D { x: a.x + dx, y: a.y + dy },
            SpecPoint2D { x: b.x + dx, y: b.y + dy },
        ) == spec_orient(o, a, b),
{
}

/// Cauchy mean-width rational interval enclosure preserves `mw_lo <= mw_hi`
/// whenever `perim_lo <= perim_hi` and `0 < pi_lo <= pi_hi`.
pub proof fn lemma_mean_width_interval_sound(
    perim_lo: nat,
    perim_hi: nat,
    pi_den: nat,
    pi_lo: nat,
    pi_hi: nat,
)
    requires
        perim_lo <= perim_hi,
        pi_den > 0,
        pi_lo > 0,
        pi_lo <= pi_hi,
    ensures
        (perim_lo * pi_den) / pi_hi <= (((perim_hi * pi_den) + pi_lo - 1) as nat) / pi_lo,
{
    let num_lo = perim_lo * pi_den;
    let num_hi = perim_hi * pi_den;
    assert(num_lo <= num_hi) by (nonlinear_arith)
        requires
            perim_lo <= perim_hi,
            pi_den > 0,
            num_lo == perim_lo * pi_den,
            num_hi == perim_hi * pi_den,
    ;
    // q_lo <= num_lo / pi_hi <= num_hi / pi_lo <= ceil(num_hi / pi_lo)
    let q_lo = num_lo / pi_hi;
    assert(q_lo * pi_hi <= num_lo) by (nonlinear_arith)
        requires
            pi_hi > 0,
            q_lo == num_lo / pi_hi,
    ;
    assert(q_lo * pi_lo <= q_lo * pi_hi) by (nonlinear_arith)
        requires
            pi_lo <= pi_hi,
    ;
    assert(q_lo * pi_lo <= num_hi);
    assert(q_lo <= num_hi / pi_lo) by (nonlinear_arith)
        requires
            pi_lo > 0,
            q_lo * pi_lo <= num_hi,
    ;
    assert(num_hi / pi_lo <= ((num_hi + pi_lo - 1) as nat) / pi_lo) by (nonlinear_arith)
        requires
            pi_lo > 0,
    ;
}

/// Exact Bruhat-Tits CAT(0) CN inequality holds for every triple in `R^2`
/// (with 2x-scaled integer coordinates so the midpoint `m` is exact).
pub proof fn lemma_cat0_cn_inequality_euclidean_2d(
    a: SpecPoint2D,
    b: SpecPoint2D,
    c: SpecPoint2D,
)
    ensures
        spec_cn_inequality(
            spec_dist_sq(SpecPoint2D { x: 2 * a.x, y: 2 * a.y }, SpecPoint2D { x: 2 * b.x, y: 2 * b.y }),
            spec_dist_sq(SpecPoint2D { x: 2 * a.x, y: 2 * a.y }, SpecPoint2D { x: 2 * c.x, y: 2 * c.y }),
            spec_dist_sq(SpecPoint2D { x: 2 * b.x, y: 2 * b.y }, SpecPoint2D { x: 2 * c.x, y: 2 * c.y }),
            spec_dist_sq(SpecPoint2D { x: 2 * a.x, y: 2 * a.y }, SpecPoint2D { x: b.x + c.x, y: b.y + c.y }),
        ),
{
    let ax = a.x;
    let ay = a.y;
    let bx = b.x;
    let by = b.y;
    let cx = c.x;
    let cy = c.y;
    // Apply the 1D parallelogram law independently to x and y coordinates.
    let ux = 2 * ax - (bx + cx);
    let vx = 2 * bx - 2 * cx;
    let abx = 2 * ax - 2 * bx;
    let acx = 2 * ax - 2 * cx;
    assert(4 * (ux * ux) + (vx * vx) == 2 * (abx * abx) + 2 * (acx * acx))
        by (nonlinear_arith)
        requires
            ux == 2 * ax - (bx + cx),
            vx == 2 * bx - 2 * cx,
            abx == 2 * ax - 2 * bx,
            acx == 2 * ax - 2 * cx;
    let uy = 2 * ay - (by + cy);
    let vy = 2 * by - 2 * cy;
    let aby = 2 * ay - 2 * by;
    let acy = 2 * ay - 2 * cy;
    assert(4 * (uy * uy) + (vy * vy) == 2 * (aby * aby) + 2 * (acy * acy))
        by (nonlinear_arith)
        requires
            uy == 2 * ay - (by + cy),
            vy == 2 * by - 2 * cy,
            aby == 2 * ay - 2 * by,
            acy == 2 * ay - 2 * cy;
}

/// Non-negative submodularity directly implies subadditivity.
pub proof fn lemma_submodular_implies_subadditive(
    f_a: nat,
    f_b: nat,
    f_union: nat,
    f_inter: nat,
)
    requires
        f_a + f_b >= f_union + f_inter,
    ensures
        f_union <= f_a + f_b,
{
}

/// Contribution of one undirected non-negative edge `(u, v)` to a cut is
/// symmetric and submodular across any two subsets `A` and `B`.
pub proof fn lemma_single_edge_cut_symmetric_and_submodular(
    w: nat,
    u_in_a: bool,
    v_in_a: bool,
    u_in_b: bool,
    v_in_b: bool,
)
    ensures
        (if u_in_a != v_in_a { w } else { 0nat })
            == (if !u_in_a != !v_in_a { w } else { 0nat }),
        (if u_in_a != v_in_a { w } else { 0nat }) + (if u_in_b != v_in_b { w } else { 0nat })
            >= (if (u_in_a || u_in_b) != (v_in_a || v_in_b) { w } else { 0nat })
                + (if (u_in_a && u_in_b) != (v_in_a && v_in_b) { w } else { 0nat }),
{
}

/// Fail-closed cut-rank budget monotonicity.
pub proof fn lemma_cut_rank_budget_monotone(rk_a: nat, rk_b: nat, rk_union: nat, budget_a: nat, budget_b: nat)
    requires
        rk_union <= rk_a + rk_b,
        rk_a <= budget_a,
        rk_b <= budget_b,
    ensures
        rk_union <= budget_a + budget_b,
{
}

/// Direct refinement: production `TwoErrorBound::exceeds_budget` fails closed
/// on both budget exceedance and `u64` addition overflow.
pub fn verify_two_error_bound_refinement(
    eps_stat: u64,
    eps_approx: u64,
    budget: u64,
) -> (exceeds: bool)
    ensures
        exceeds <==> (eps_stat as int + eps_approx as int > budget as int),
{
    let b = atg::TwoErrorBound::<16>::new(eps_stat, eps_approx).unwrap();
    b.exceeds_budget(budget)
}

/// Direct refinement: production `TwoErrorBound::add` is commutative and
/// dominates both operands whenever neither component overflows `u64`.
pub fn verify_two_error_bound_add_refinement(
    a_stat: u64,
    a_approx: u64,
    b_stat: u64,
    b_approx: u64,
) -> (res: Option<atg::TwoErrorBound<16>>)
    ensures
        match res {
            Some(s) =>
                s.spec_eps_stat() as int == a_stat as int + b_stat as int
                    && s.spec_eps_approx() as int == a_approx as int + b_approx as int
                    && s.spec_eps_stat() >= a_stat
                    && s.spec_eps_stat() >= b_stat
                    && s.spec_eps_approx() >= a_approx
                    && s.spec_eps_approx() >= b_approx,
            None =>
                a_stat as int + b_stat as int > u64::MAX as int
                    || a_approx as int + b_approx as int > u64::MAX as int,
        },
{
    let a = atg::TwoErrorBound::<16>::new(a_stat, a_approx).unwrap();
    let b = atg::TwoErrorBound::<16>::new(b_stat, b_approx).unwrap();
    a.add(b)
}

/// Direct refinement: production `TwoErrorBound::compose_parallel` takes
/// `max(eps_stat)` and sums `eps_approx`, never exceeding sequential `add`.
pub fn verify_two_error_bound_parallel_refinement(
    a_stat: u64,
    a_approx: u64,
    b_stat: u64,
    b_approx: u64,
) -> (res: Option<atg::TwoErrorBound<16>>)
    ensures
        match res {
            Some(p) =>
                p.spec_eps_stat() >= a_stat
                    && p.spec_eps_stat() >= b_stat
                    && p.spec_eps_approx() as int == a_approx as int + b_approx as int,
            None => a_approx as int + b_approx as int > u64::MAX as int,
        },
{
    let a = atg::TwoErrorBound::<16>::new(a_stat, a_approx).unwrap();
    let b = atg::TwoErrorBound::<16>::new(b_stat, b_approx).unwrap();
    a.compose_parallel(b)
}

/// Direct refinement: production `orient` matches exact integer cross product
/// over all validated `Point2D` triples and is antisymmetric.
pub fn verify_orient_refinement(
    o: atg::Point2D,
    a: atg::Point2D,
    b: atg::Point2D,
) -> (ab: i128)
    requires
        -atg::MAX_COORD <= o.x && o.x <= atg::MAX_COORD,
        -atg::MAX_COORD <= o.y && o.y <= atg::MAX_COORD,
        -atg::MAX_COORD <= a.x && a.x <= atg::MAX_COORD,
        -atg::MAX_COORD <= a.y && a.y <= atg::MAX_COORD,
        -atg::MAX_COORD <= b.x && b.x <= atg::MAX_COORD,
        -atg::MAX_COORD <= b.y && b.y <= atg::MAX_COORD,
    ensures
        ab as int == spec_orient(
            SpecPoint2D { x: o.x as int, y: o.y as int },
            SpecPoint2D { x: a.x as int, y: a.y as int },
            SpecPoint2D { x: b.x as int, y: b.y as int },
        ),
{
    let ab = atg::orient(o, a, b);
    let ba = atg::orient(o, b, a);
    proof {
        lemma_orient_antisymmetric_and_self_zero(
            SpecPoint2D { x: o.x as int, y: o.y as int },
            SpecPoint2D { x: a.x as int, y: a.y as int },
            SpecPoint2D { x: b.x as int, y: b.y as int },
        );
        assert(ab as int == -(ba as int));
    }
    ab
}

/// Direct refinement: production `check_cn_inequality` agrees exactly with
/// `spec_cn_inequality` whenever neither side overflows `u128` and fails closed
/// on overflow.
pub fn verify_cn_inequality_refinement(
    d_ab_sq: u128,
    d_ac_sq: u128,
    d_bc_sq: u128,
    d_am_sq: u128,
) -> (ok: bool)
    ensures
        ok <==> (4 * (d_am_sq as int) + (d_bc_sq as int) <= u128::MAX as int
            && 2 * ((d_ab_sq as int) + (d_ac_sq as int)) <= u128::MAX as int
            && spec_cn_inequality(d_ab_sq as int, d_ac_sq as int, d_bc_sq as int, d_am_sq as int)),
{
    atg::check_cn_inequality(d_ab_sq, d_ac_sq, d_bc_sq, d_am_sq)
}

/// Direct refinement: production `verify_submodularity` implies
/// `verify_subadditivity` over all non-overflowing `u128` values.
pub fn verify_submodularity_implies_subadditivity_refinement(
    f_a: u128,
    f_b: u128,
    f_union: u128,
    f_inter: u128,
) -> (pair: (bool, bool))
    ensures
        pair.0 ==> pair.1,
        pair.1 <==> (f_a as int + f_b as int <= u128::MAX as int
            && f_union as int <= f_a as int + f_b as int),
{
    let submod = atg::verify_submodularity(f_a, f_b, f_union, f_inter);
    let subadd = atg::verify_subadditivity(f_a, f_b, f_union);
    proof {
        if submod {
            lemma_submodular_implies_subadditive(
                f_a as nat,
                f_b as nat,
                f_union as nat,
                f_inter as nat,
            );
        }
    }
    (submod, subadd)
}

} // verus!

fn main() {}
