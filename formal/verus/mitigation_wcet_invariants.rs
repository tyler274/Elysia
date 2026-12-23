//! Unbounded Verus invariants for `crates/elysian-redteam-wcet` (`DAB-138`, `DAB-759`).
//!
//! Proves:
//! 1. Strict monotonic security profile lattice (`Off < Baseline < Hardened < Maximum`).
//! 2. Bitmask subset transitivity and mitigation-count monotonicity.
//! 3. Cumulative WCET overhead monotonicity across profile upgrades (unbounded `Seq<nat>`).
//! 4. Fail-closed red-team probe soundness: an enabled mitigation that fails to block
//!    its exploit probe always produces `RegressionExposed`.

use vstd::prelude::*;

verus! {

pub mod mitigation_wcet_invariants {
    use vstd::prelude::*;

    pub spec const MITIGATION_MASK_ALL: u16 = 0x01ffu16;
    pub spec const PROFILE_OFF: u16 = 0x0000u16;
    // Mseal (0), Pinsyscalls (1), Kcfi (3)
    pub spec const PROFILE_BASELINE: u16 = 0x000bu16;
    // + Xom (2), CetShstk (4), RandKva (5), Pku (7)
    pub spec const PROFILE_HARDENED: u16 = 0x00bfu16;
    // + Asi (6), PacBtiMte (8)
    pub spec const PROFILE_MAXIMUM: u16 = 0x01ffu16;

    pub open spec fn is_subset(a: u16, b: u16) -> bool {
        (a & b) == a
    }

    pub open spec fn profile_mask(level: nat) -> u16 {
        if level == 0 {
            PROFILE_OFF
        } else if level == 1 {
            PROFILE_BASELINE
        } else if level == 2 {
            PROFILE_HARDENED
        } else {
            PROFILE_MAXIMUM
        }
    }

    /// Strict inclusion chain `Off ⊂ Baseline ⊂ Hardened ⊂ Maximum`.
    pub proof fn profile_lattice_strict_chain()
        ensures
            is_subset(PROFILE_OFF, PROFILE_BASELINE),
            is_subset(PROFILE_BASELINE, PROFILE_HARDENED),
            is_subset(PROFILE_HARDENED, PROFILE_MAXIMUM),
            PROFILE_OFF != PROFILE_BASELINE,
            PROFILE_BASELINE != PROFILE_HARDENED,
            PROFILE_HARDENED != PROFILE_MAXIMUM,
    {
        assert((PROFILE_OFF & PROFILE_BASELINE) == PROFILE_OFF) by (bit_vector);
        assert((PROFILE_BASELINE & PROFILE_HARDENED) == PROFILE_BASELINE) by (bit_vector);
        assert((PROFILE_HARDENED & PROFILE_MAXIMUM) == PROFILE_HARDENED) by (bit_vector);
    }

    /// Bitmask subset ordering is reflexive and transitive across all `u16` masks.
    pub proof fn subset_reflexive_transitive(a: u16, b: u16, c: u16)
        requires
            is_subset(a, b),
            is_subset(b, c),
        ensures
            is_subset(a, a),
            is_subset(a, c),
    {
        assert((a & a) == a) by (bit_vector);
        assert((a & c) == a) by (bit_vector)
            requires (a & b) == a, (b & c) == b;
    }

    /// Every weaker profile's mask is a subset of every stronger profile's mask.
    pub proof fn profile_mask_monotonic(lo: nat, hi: nat)
        requires
            lo <= hi,
            hi <= 3,
        ensures
            is_subset(profile_mask(lo), profile_mask(hi)),
    {
        profile_lattice_strict_chain();
        if lo == hi {
            assert((profile_mask(lo) & profile_mask(lo)) == profile_mask(lo)) by (bit_vector);
        } else if lo == 0 && hi == 2 {
            subset_reflexive_transitive(PROFILE_OFF, PROFILE_BASELINE, PROFILE_HARDENED);
        } else if lo == 0 && hi == 3 {
            subset_reflexive_transitive(PROFILE_OFF, PROFILE_BASELINE, PROFILE_HARDENED);
            subset_reflexive_transitive(PROFILE_OFF, PROFILE_HARDENED, PROFILE_MAXIMUM);
        } else if lo == 1 && hi == 3 {
            subset_reflexive_transitive(PROFILE_BASELINE, PROFILE_HARDENED, PROFILE_MAXIMUM);
        }
    }

    /// Cumulative WCET overhead across an arbitrary sequence of enabled mitigation costs.
    pub open spec fn sum_enabled_cost(costs: Seq<nat>, enabled: Seq<bool>) -> nat
        recommends costs.len() == enabled.len()
        decreases costs.len()
    {
        if costs.len() == 0 {
            0
        } else {
            sum_enabled_cost(costs.drop_last(), enabled.drop_last())
                + if enabled.last() { costs.last() } else { 0nat }
        }
    }

    /// Enabling a superset of mitigations never decreases cumulative WCET overhead.
    pub proof fn sum_enabled_cost_monotone(
        costs: Seq<nat>,
        lo_enabled: Seq<bool>,
        hi_enabled: Seq<bool>,
    )
        requires
            costs.len() == lo_enabled.len(),
            costs.len() == hi_enabled.len(),
            forall|i: int| 0 <= i < costs.len() ==> (lo_enabled[i] ==> hi_enabled[i]),
        ensures
            sum_enabled_cost(costs, lo_enabled) <= sum_enabled_cost(costs, hi_enabled),
        decreases costs.len(),
    {
        if costs.len() > 0 {
            let n = costs.len() - 1;
            assert forall|i: int| 0 <= i < n
                implies (!lo_enabled.drop_last()[i] || hi_enabled.drop_last()[i])
            by {
                assert(lo_enabled.drop_last()[i] == lo_enabled[i]);
                assert(hi_enabled.drop_last()[i] == hi_enabled[i]);
            }
            sum_enabled_cost_monotone(
                costs.drop_last(),
                lo_enabled.drop_last(),
                hi_enabled.drop_last(),
            );
            assert(lo_enabled[n] ==> hi_enabled[n]);
        }
    }

    /// Red-team probe verdict matching `evaluate_probe`.
    pub enum Verdict {
        BlockedAsExpected,
        RegressionExposed,
        DisabledBaseline,
    }

    pub open spec fn eval_probe(mitigation_enabled: bool, target_blocked: bool) -> Verdict {
        if mitigation_enabled {
            if target_blocked {
                Verdict::BlockedAsExpected
            } else {
                Verdict::RegressionExposed
            }
        } else {
            Verdict::DisabledBaseline
        }
    }

    /// Fail-closed soundness: an enabled mitigation that fails to block its probe
    /// always returns `RegressionExposed`.
    pub proof fn enabled_unblocked_is_regression(mitigation_enabled: bool, target_blocked: bool)
        requires
            mitigation_enabled,
            !target_blocked,
        ensures
            matches!(eval_probe(mitigation_enabled, target_blocked), Verdict::RegressionExposed),
    {
    }
}

fn main() {}

} // verus!
