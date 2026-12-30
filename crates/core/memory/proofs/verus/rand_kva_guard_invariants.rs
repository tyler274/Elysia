// Unbounded Verus proofs for randomized 64-bit KVA layout, entropy bounds,
// kernel guard-page boundaries, and removed static direct-map invariants
// (DAB-296, M7.9a).

use vstd::prelude::*;

verus! {

pub const MIN_KVA_ENTROPY_BITS: u32 = 16;
pub const X86_64_REMOVED_DIRECT_MAP_BASE: u64 = 0xffff_8880_0000_0000;
pub const X86_64_REMOVED_DIRECT_MAP_SIZE: u64 = 0x0000_4000_0000_0000;
pub const ARM64_REMOVED_DIRECT_MAP_BASE: u64 = 0xffff_0000_0000_0000;
pub const ARM64_REMOVED_DIRECT_MAP_SIZE: u64 = 0x0000_4000_0000_0000;
pub const MIN_LEAD_GUARD_PAGES: u64 = 1;
pub const MIN_TRAIL_GUARD_PAGES: u64 = 1;

pub open spec fn spec_ranges_overlap(a_s: int, a_e: int, b_s: int, b_e: int) -> bool {
    a_s < b_e && b_s < a_e
}

pub open spec fn spec_valid_guarded_span(
    base: u64,
    lead_bytes: u64,
    payload_bytes: u64,
    trail_bytes: u64,
) -> bool {
    lead_bytes >= 4096u64
        && payload_bytes >= 4096u64
        && trail_bytes >= 4096u64
        && base <= u64::MAX - lead_bytes
        && base + lead_bytes <= u64::MAX - payload_bytes
        && base + lead_bytes + payload_bytes <= u64::MAX - trail_bytes
}

proof fn lemma_ranges_overlap_symmetric(a_s: int, a_e: int, b_s: int, b_e: int)
    ensures
        spec_ranges_overlap(a_s, a_e, b_s, b_e) == spec_ranges_overlap(b_s, b_e, a_s, a_e),
{
}

proof fn lemma_guarded_regions_strictly_partitioned(
    base: u64,
    lead_bytes: u64,
    payload_bytes: u64,
    trail_bytes: u64,
)
    requires
        spec_valid_guarded_span(base, lead_bytes, payload_bytes, trail_bytes),
    ensures
        base < base + lead_bytes,
        base + lead_bytes < base + lead_bytes + payload_bytes,
        base + lead_bytes + payload_bytes < base + lead_bytes + payload_bytes + trail_bytes,
        !spec_ranges_overlap(
            base as int,
            base + lead_bytes,
            base + lead_bytes,
            base + lead_bytes + payload_bytes,
        ),
        !spec_ranges_overlap(
            base + lead_bytes,
            base + lead_bytes + payload_bytes,
            base + lead_bytes + payload_bytes,
            base + lead_bytes + payload_bytes + trail_bytes,
        ),
{
    assert(lead_bytes > 0);
    assert(payload_bytes > 0);
    assert(trail_bytes > 0);
}

proof fn lemma_removed_direct_map_windows_well_formed()
    ensures
        X86_64_REMOVED_DIRECT_MAP_BASE <= u64::MAX - X86_64_REMOVED_DIRECT_MAP_SIZE,
        ARM64_REMOVED_DIRECT_MAP_BASE <= u64::MAX - ARM64_REMOVED_DIRECT_MAP_SIZE,
        X86_64_REMOVED_DIRECT_MAP_BASE % 4096 == 0,
        ARM64_REMOVED_DIRECT_MAP_BASE % 4096 == 0,
{
}

proof fn lemma_entropy_slot_count_bounds_randomized_offset(
    window_base: u64,
    window_bytes: u64,
    guarded_size: u64,
    align: u64,
    slot_idx: u64,
)
    requires
        align > 0u64,
        window_bytes >= guarded_size,
        window_base <= u64::MAX - window_bytes,
        slot_idx < (((window_bytes - guarded_size) as u64) / align) + 1u64,
    ensures
        slot_idx * align <= window_bytes - guarded_size,
        window_base + slot_idx * align >= window_base,
        window_base + slot_idx * align + guarded_size <= window_base + window_bytes,
{
    let slack: int = window_bytes - guarded_size;
    let align_i: int = align as int;
    let slot_i: int = slot_idx as int;
    assert(slot_i <= slack / align_i);
    assert(slot_i * align_i <= (slack / align_i) * align_i) by (nonlinear_arith)
        requires
            align_i > 0,
            slot_i <= slack / align_i;
    assert((slack / align_i) * align_i <= slack) by (nonlinear_arith)
        requires
            align_i > 0;
}

proof fn lemma_cutover_transition_monotone(prev: u64, next: u64)
    requires
        (prev == 0u64 && next == 1u64) || (prev == 1u64 && next == 1u64),
    ensures
        prev <= next,
        next == 1u64,
{
}

fn main() {}

} // verus!
