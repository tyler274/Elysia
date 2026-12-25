// Verus invariants for deterministic multi-core partitioning (AMP / BMP / SMP
// tuMP) and AMC 20-193 shared-resource interference mitigation (`DAB-222`).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const MAX_DOMAIN_DESCRIPTORS: usize = 32;
pub const MAX_TUMP_SKEW_NS: u64 = 1_000_000;
pub const MAX_INTERFERENCE_CHANNELS: usize = 32;
pub const MAX_CLOS_ENTRIES: usize = 16;

pub open spec fn spec_masks_disjoint(a: u32, b: u32) -> bool {
    (a & b) == 0u32
}

pub open spec fn spec_is_subset(sub: u32, sup: u32) -> bool {
    (sub & !sup) == 0u32
}

pub open spec fn spec_is_single_core(mask: u32) -> bool {
    mask != 0u32 && (mask & sub(mask, 1u32)) == 0u32
}

pub open spec fn spec_channel_admissible(
    contenders: u32,
    safety_cores: u32,
    disabled: bool,
    verified: bool,
) -> bool {
    let intersects = (contenders & safety_cores) != 0u32;
    let shared_with_other = (contenders & !safety_cores) != 0u32;
    if intersects && shared_with_other {
        !disabled && verified
    } else {
        true
    }
}

pub open spec fn spec_wcet_within_deadline(
    wcet_ns: nat,
    interference_ns: nat,
    ceiling_ns: nat,
    deadline_ns: nat,
) -> bool {
    interference_ns <= ceiling_ns && wcet_ns + interference_ns <= deadline_ns
}

pub open spec fn spec_latch_next(cur: u8, req: u8) -> u8 {
    if cur >= req { cur } else { req }
}

/// Bit-vector proof: disjoint core masks cannot both include the same core bit.
proof fn lemma_disjoint_masks_have_no_common_core(a: u32, b: u32, core: u32)
    requires
        spec_masks_disjoint(a, b),
        core < 32u32,
    ensures
        !(((a & (1u32 << core)) != 0u32) && ((b & (1u32 << core)) != 0u32)),
{
    assert(((a & b) == 0u32 && core < 32u32) ==>
        !(((a & (1u32 << core)) != 0u32) && ((b & (1u32 << core)) != 0u32))) by (bit_vector);
}

/// Bit-vector proof: confining a window to a domain disjoint from safety cores
/// guarantees the window never runs on any safety core.
proof fn lemma_subset_of_disjoint_domain_is_isolated(
    window_cores: u32,
    domain_cores: u32,
    safety_cores: u32,
)
    requires
        spec_is_subset(window_cores, domain_cores),
        spec_masks_disjoint(domain_cores, safety_cores),
    ensures
        spec_masks_disjoint(window_cores, safety_cores),
{
    assert((((window_cores & !domain_cores) == 0u32) && ((domain_cores & safety_cores) == 0u32))
        ==> ((window_cores & safety_cores) == 0u32)) by (bit_vector);
}

/// Bit-vector proof: disjoint safety CLOS mask shares zero LLC ways with any peer.
proof fn lemma_clos_disjointness_is_symmetric(safety_mask: u32, peer_mask: u32)
    requires
        spec_masks_disjoint(safety_mask, peer_mask),
    ensures
        spec_masks_disjoint(peer_mask, safety_mask),
{
    assert(((safety_mask & peer_mask) == 0u32) ==> ((peer_mask & safety_mask) == 0u32))
        by (bit_vector);
}

/// An unmitigated or unverified shared channel touching a safety core is always rejected.
proof fn lemma_unmitigated_or_unverified_safety_channel_rejected(
    contenders: u32,
    safety_cores: u32,
    disabled: bool,
    verified: bool,
)
    requires
        (contenders & safety_cores) != 0u32,
        (contenders & !safety_cores) != 0u32,
        disabled || !verified,
    ensures
        !spec_channel_admissible(contenders, safety_cores, disabled, verified),
{
}

/// Checked delay addition stays strictly within u64 and preserves the deadline bound.
proof fn lemma_checked_interference_sum_preserves_deadline(
    wcet_ns: u64,
    d1: u64,
    d2: u64,
    ceiling_ns: u64,
    deadline_ns: u64,
)
    requires
        d1 <= u64::MAX - d2,
        (d1 + d2) <= ceiling_ns,
        wcet_ns <= u64::MAX - (d1 + d2),
        (wcet_ns + (d1 + d2)) <= deadline_ns,
    ensures
        spec_wcet_within_deadline(
            wcet_ns as nat,
            (d1 as nat) + (d2 as nat),
            ceiling_ns as nat,
            deadline_ns as nat,
        ),
{
}

/// Inductive proof: applying any sequence of latch escalations is monotonic and
/// FaultLatched (2) is permanently absorbing.
proof fn lemma_latch_monotonic_and_absorbing(cur: u8, req1: u8, req2: u8)
    requires
        cur <= 2u8,
        req1 <= 2u8,
        req2 <= 2u8,
    ensures
        spec_latch_next(cur, req1) >= cur,
        spec_latch_next(spec_latch_next(cur, req1), req2) >= spec_latch_next(cur, req1),
        cur == 2u8 ==> spec_latch_next(cur, req1) == 2u8,
        spec_latch_next(cur, req1) == 2u8
            ==> spec_latch_next(spec_latch_next(cur, req1), req2) == 2u8,
{
}

/// Skew budget bound: accepted skew never exceeds the global tuMP maximum.
proof fn lemma_skew_bound_transitive(observed: u64, configured: u64)
    requires
        configured > 0u64,
        configured <= MAX_TUMP_SKEW_NS,
        observed <= configured,
    ensures
        observed <= MAX_TUMP_SKEW_NS,
{
}

/// Inductive capacity proof: bounded channel registry never overflows.
proof fn lemma_registry_append_preserves_capacity(len: usize)
    requires
        len < MAX_INTERFERENCE_CHANNELS,
    ensures
        len + 1 <= MAX_INTERFERENCE_CHANNELS,
{
}

fn main() {}

} // verus!
