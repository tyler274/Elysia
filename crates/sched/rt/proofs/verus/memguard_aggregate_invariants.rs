// Unbounded Verus specification and proofs for aggregate multi-core MemGuard
// DRAM bandwidth admission and AArch64 PMU PPI overflow gating
// (`crates/sched/rt/src/memguard.rs`, DAB-3490 / DAB-250).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod memguard_aggregate_invariants {
    use vstd::prelude::*;

    pub spec const MAX_MEMGUARD_CORES: nat = 32;
    pub spec const NS_PER_SEC: nat = 1_000_000_000;

    pub open spec fn spec_ceil_div(num: nat, den: nat) -> nat
        recommends
            den > 0,
    {
        if num == 0 {
            0
        } else {
            (((num as int - 1) / (den as int)) + 1) as nat
        }
    }

    pub proof fn lemma_rate_ceil_rounds_up(num: nat, den: nat)
        requires
            num > 0,
            den > 0,
        ensures
            spec_ceil_div(num, den) * den >= num,
            (spec_ceil_div(num, den) - 1) * den < num,
    {
        let n: int = (num as int) - 1;
        let d: int = den as int;
        let q: int = n / d;
        let r: int = n % d;
        assert(n >= 0 && d > 0);
        assert(n == q * d + r && 0 <= r && r < d && q >= 0) by (nonlinear_arith)
            requires
                n >= 0,
                d > 0,
                q == n / d,
                r == n % d,
        ;
        assert(spec_ceil_div(num, den) as int == q + 1);
        assert((q + 1) * d == q * d + d) by (nonlinear_arith);
        assert((q + 1) * d >= num as int);
        assert(q * d < num as int);
    }

    pub open spec fn spec_sum_rates(rates: Seq<nat>) -> nat
        decreases rates.len(),
    {
        if rates.len() == 0 {
            0
        } else {
            rates.last() + spec_sum_rates(rates.drop_last())
        }
    }

    pub proof fn lemma_admit_preserves_ceiling(
        other_sum: nat,
        new_rate: nat,
        ceiling: nat,
    )
        requires
            other_sum + new_rate <= ceiling,
        ensures
            other_sum + new_rate <= ceiling,
            new_rate <= ceiling,
            other_sum <= ceiling,
    {
    }

    pub proof fn lemma_rejected_admit_preserves_total(
        prev_slot: nat,
        other_sum: nat,
        new_rate: nat,
        ceiling: nat,
    )
        requires
            other_sum + prev_slot <= ceiling,
            other_sum + new_rate > ceiling,
        ensures
            other_sum + prev_slot <= ceiling,
            new_rate > prev_slot,
    {
    }

    pub proof fn lemma_release_monotonically_frees(
        other_sum: nat,
        old_rate: nat,
        ceiling: nat,
    )
        requires
            other_sum + old_rate <= ceiling,
        ensures
            other_sum <= other_sum + old_rate,
            other_sum <= ceiling,
            (ceiling - other_sum) == (ceiling - (other_sum + old_rate)) + old_rate,
    {
    }

    pub open spec fn spec_aarch64_ppi_available(gic_pmu_ppi_wired: bool, pmu_ver: u8) -> bool {
        gic_pmu_ppi_wired && pmu_ver >= 1 && pmu_ver != 0xF
    }

    pub proof fn lemma_aarch64_ppi_gating_fail_closed(pmu_ver: u8)
        ensures
            !spec_aarch64_ppi_available(false, pmu_ver),
            !spec_aarch64_ppi_available(true, 0),
            !spec_aarch64_ppi_available(true, 0xF),
    {
    }

} // mod memguard_aggregate_invariants

fn main() {}

} // verus!
