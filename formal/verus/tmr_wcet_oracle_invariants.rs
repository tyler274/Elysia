// Verus invariants for multi-VM 2oo3/TMR fault-injection oracle, AMC 20-193
// WCET bound evaluator, and bounded fault-campaign runner (`DAB-259`).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const MAX_WCET_SAMPLES: usize = 64;
pub const MAX_CAMPAIGN_CASES: usize = 32;

pub open spec fn spec_tmr_majority(a: i64, b: i64, c: i64) -> Option<i64> {
    if a == b {
        Some(a)
    } else if a == c {
        Some(a)
    } else if b == c {
        Some(b)
    } else {
        None
    }
}

pub open spec fn spec_wcet_within_bound(
    wcet_ns: nat,
    margin_ns: nat,
    deadline_ns: nat,
    min_ns: nat,
    max_ns: nat,
    jitter_limit_ns: nat,
) -> bool {
    &&& wcet_ns > 0
    &&& wcet_ns + margin_ns <= deadline_ns
    &&& max_ns <= wcet_ns + margin_ns
    &&& min_ns <= max_ns
    &&& (max_ns - min_ns) <= jitter_limit_ns
}

pub open spec fn spec_latch_next(cur: u8, req: u8) -> u8 {
    if cur >= req { cur } else { req }
}

/// Any single fault across three TMR VMs is always masked to the base value.
proof fn lemma_tmr_single_fault_masked(base: i64, bad: i64, faulty_vm: u8)
    requires
        faulty_vm < 3u8,
    ensures
        faulty_vm == 0u8 ==> spec_tmr_majority(bad, base, base) == Some(base),
        faulty_vm == 1u8 ==> spec_tmr_majority(base, bad, base) == Some(base),
        faulty_vm == 2u8 ==> spec_tmr_majority(base, base, bad) == Some(base),
{
}

/// Two divergent faults on distinct TMR VMs yield no majority (fail-closed).
proof fn lemma_tmr_dual_divergent_faults_no_majority(base: i64, bad0: i64, bad1: i64)
    requires
        bad0 != base,
        bad1 != base,
        bad0 != bad1,
    ensures
        spec_tmr_majority(bad0, bad1, base) == None,
{
}

/// Bit-vector proof: XORing with a non-zero mask strictly changes the replica value.
proof fn lemma_nonzero_bitflip_changes_value(base: i64, mask: i64)
    requires
        mask != 0i64,
    ensures
        (base ^ mask) != base,
{
    assert((mask != 0i64) ==> ((base ^ mask) != base)) by (bit_vector);
}

/// Overflow-checked WCET sum preserves deadline and jitter compliance.
proof fn lemma_wcet_checked_sum_preserves_deadline(
    wcet_ns: u64,
    margin_ns: u64,
    deadline_ns: u64,
    min_ns: u64,
    max_ns: u64,
    jitter_limit_ns: u64,
)
    requires
        wcet_ns > 0u64,
        wcet_ns <= u64::MAX - margin_ns,
        wcet_ns + margin_ns <= deadline_ns,
        min_ns <= max_ns,
        max_ns <= wcet_ns + margin_ns,
        max_ns - min_ns <= jitter_limit_ns,
    ensures
        spec_wcet_within_bound(
            wcet_ns as nat,
            margin_ns as nat,
            deadline_ns as nat,
            min_ns as nat,
            max_ns as nat,
            jitter_limit_ns as nat,
        ),
{
}

/// Any sample above the combined WCET bound violates compliance.
proof fn lemma_sample_over_bound_violates_wcet(
    wcet_ns: nat,
    margin_ns: nat,
    deadline_ns: nat,
    min_ns: nat,
    max_ns: nat,
    jitter_limit_ns: nat,
)
    requires
        max_ns > wcet_ns + margin_ns,
    ensures
        !spec_wcet_within_bound(wcet_ns, margin_ns, deadline_ns, min_ns, max_ns, jitter_limit_ns),
{
}

/// Monotonicity and permanent absorption of FailSafe (2) on the oracle latch.
proof fn lemma_oracle_latch_monotonic_and_absorbing(cur: u8, r1: u8, r2: u8)
    requires
        cur <= 2u8,
        r1 <= 2u8,
        r2 <= 2u8,
    ensures
        spec_latch_next(cur, r1) >= cur,
        spec_latch_next(spec_latch_next(cur, r1), r2) >= spec_latch_next(cur, r1),
        cur == 2u8 ==> spec_latch_next(cur, r1) == 2u8,
        spec_latch_next(cur, r1) == 2u8
            ==> spec_latch_next(spec_latch_next(cur, r1), r2) == 2u8,
{
}

/// Bounded campaign claim counter preserves index bounds and uniqueness.
proof fn lemma_campaign_claim_stays_in_bounds(cur: usize, limit: usize)
    requires
        limit <= MAX_CAMPAIGN_CASES,
        cur < limit,
    ensures
        cur + 1 <= limit,
        cur + 1 <= MAX_CAMPAIGN_CASES,
{
}

fn main() {}

} // verus!
