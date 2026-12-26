use vstd::prelude::*;

verus! {

pub open spec fn next_reap_threshold_spec(live_count: nat) -> nat {
    let doubled = live_count * 2;
    if doubled < 2 { 2 } else { doubled }
}

pub open spec fn next_reap_threshold_u64(live_count: u64) -> u64 {
    let doubled = if live_count > u64::MAX / 2 { u64::MAX } else { (live_count * 2) as u64 };
    if doubled < 2u64 { 2u64 } else { doubled }
}

pub open spec fn extent_fits_spec(start: nat, len: nat, limit: nat) -> bool {
    start <= limit && len <= limit - start
}

proof fn lemma_reap_threshold_floor_at_least_two(live_count: nat)
    ensures
        next_reap_threshold_spec(live_count) >= 2,
{
}

proof fn lemma_reap_threshold_covers_live_count(live_count: nat)
    ensures
        next_reap_threshold_spec(live_count) >= live_count,
{
}

proof fn lemma_reap_threshold_monotonic(a: nat, b: nat)
    requires
        a <= b,
    ensures
        next_reap_threshold_spec(a) <= next_reap_threshold_spec(b),
{
}

proof fn lemma_reap_threshold_transient_walk_stays_two()
    ensures
        next_reap_threshold_spec(0) == 2,
        next_reap_threshold_spec(1) == 2,
{
}

proof fn lemma_reap_threshold_u64_saturates_safely(live_count: u64)
    ensures
        next_reap_threshold_u64(live_count) >= 2u64,
        live_count > u64::MAX / 2 ==> next_reap_threshold_u64(live_count) == u64::MAX,
        live_count <= u64::MAX / 2 ==> next_reap_threshold_u64(live_count) >= live_count,
{
}

proof fn lemma_reap_amortizes_at_least_live_inserts(live_count: nat)
    requires
        live_count >= 1,
    ensures
        next_reap_threshold_spec(live_count) - live_count == live_count,
{
}

proof fn lemma_extent_fits_implies_no_overflow(start: u64, len: u64, limit: u64)
    requires
        extent_fits_spec(start as nat, len as nat, limit as nat),
    ensures
        (start as nat) + (len as nat) <= (limit as nat),
        (start as nat) + (len as nat) <= u64::MAX as nat,
{
}

proof fn lemma_extent_fits_subrange(start: nat, len: nat, limit: nat, delta: nat)
    requires
        extent_fits_spec(start, len, limit),
        delta <= len,
    ensures
        extent_fits_spec(start + delta, (len - delta) as nat, limit),
{
}

proof fn lemma_extent_fits_zero_len_at_limit(limit: nat)
    ensures
        extent_fits_spec(limit, 0, limit),
        !extent_fits_spec(limit + 1, 0, limit),
{
}

proof fn lemma_fletcher4_alignment_preserved(n_words: nat)
    ensures
        (n_words * 4) % 4 == 0,
{
    assert((n_words * 4) % 4 == 0) by (nonlinear_arith);
}

proof fn lemma_fletcher2_alignment_preserved(n_pairs: nat)
    ensures
        (n_pairs * 16) % 16 == 0,
{
    assert((n_pairs * 16) % 16 == 0) by (nonlinear_arith);
}

proof fn lemma_xfs_crc_field_bounds(crc_offset: u64, buf_len: u64)
    requires
        crc_offset <= u64::MAX - 4u64,
        crc_offset + 4u64 <= buf_len,
    ensures
        crc_offset < buf_len,
        crc_offset + 4u64 <= buf_len,
{
}

fn main() {}

} // verus!
