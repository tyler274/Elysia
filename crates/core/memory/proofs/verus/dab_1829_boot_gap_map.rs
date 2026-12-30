// Standalone Verus formal model for `DAB-1829` early-boot `PAGE_OFFSET` gap
// subtraction (`crates/core/memory/src/boot_gap_map.rs`).

use vstd::prelude::*;

verus! {

pub const MAX_GAP_RANGES: u64 = 64;
pub const PAGE_SIZE: u64 = 4096;

pub open spec fn is_non_empty_spec(start: u64, end: u64) -> bool {
    start < end
}

pub open spec fn is_page_aligned_spec(start: u64, end: u64) -> bool {
    (start % PAGE_SIZE) == 0u64 && (end % PAGE_SIZE) == 0u64
}

pub open spec fn overlaps_spec(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    is_non_empty_spec(a_start, a_end)
        && is_non_empty_spec(b_start, b_end)
        && a_start < b_end
        && b_start < a_end
}

pub open spec fn align_floor_clamped_spec(raw_start: u64, floor: u64) -> int {
    let aligned = (raw_start as int) - ((raw_start as int) % (PAGE_SIZE as int));
    if aligned < (floor as int) {
        floor as int
    } else {
        aligned
    }
}

pub open spec fn align_ceil_page_spec(raw_end: u64) -> int {
    let rem = (raw_end as int) % (PAGE_SIZE as int);
    if rem == 0 {
        raw_end as int
    } else {
        (raw_end as int) + ((PAGE_SIZE as int) - rem)
    }
}

pub proof fn lemma_split_left_and_right_disjoint_and_inside_target(
    cur_start: u64,
    cur_end: u64,
    cov_start: u64,
    cov_end: u64,
)
    requires
        is_non_empty_spec(cur_start, cur_end),
        is_non_empty_spec(cov_start, cov_end),
        cov_start > cur_start,
        cov_end < cur_end,
    ensures
        is_non_empty_spec(cur_start, cov_start),
        is_non_empty_spec(cov_end, cur_end),
        !overlaps_spec(cur_start, cov_start, cov_start, cov_end),
        !overlaps_spec(cov_end, cur_end, cov_start, cov_end),
        !overlaps_spec(cur_start, cov_start, cov_end, cur_end),
        cov_start >= cur_start && cov_end <= cur_end,
{
}

pub proof fn lemma_trim_right_preserves_disjointness(
    cur_start: u64,
    cur_end: u64,
    cov_start: u64,
    cov_end: u64,
)
    requires
        is_non_empty_spec(cur_start, cur_end),
        is_non_empty_spec(cov_start, cov_end),
        cov_start > cur_start,
        cov_start < cur_end,
        cov_end >= cur_end,
    ensures
        is_non_empty_spec(cur_start, cov_start),
        !overlaps_spec(cur_start, cov_start, cov_start, cov_end),
        cov_start <= cur_end,
{
}

pub proof fn lemma_trim_left_preserves_disjointness(
    cur_start: u64,
    cur_end: u64,
    cov_start: u64,
    cov_end: u64,
)
    requires
        is_non_empty_spec(cur_start, cur_end),
        is_non_empty_spec(cov_start, cov_end),
        cov_start <= cur_start,
        cov_end > cur_start,
        cov_end < cur_end,
    ensures
        is_non_empty_spec(cov_end, cur_end),
        !overlaps_spec(cov_end, cur_end, cov_start, cov_end),
        cov_end >= cur_start,
{
}

pub proof fn lemma_full_cover_removes_interval(
    cur_start: u64,
    cur_end: u64,
    cov_start: u64,
    cov_end: u64,
)
    requires
        is_non_empty_spec(cur_start, cur_end),
        cov_start <= cur_start,
        cov_end >= cur_end,
    ensures
        overlaps_spec(cur_start, cur_end, cov_start, cov_end),
{
}

pub proof fn lemma_ovmf_hole_covered_exactly()
    ensures
        is_non_empty_spec(0x0080_0000u64, 0x0090_0000u64),
        is_page_aligned_spec(0x0080_0000u64, 0x0090_0000u64),
        !overlaps_spec(0x0080_0000u64, 0x0090_0000u64, 0x0010_0000u64, 0x0080_0000u64),
        !overlaps_spec(0x0080_0000u64, 0x0090_0000u64, 0x0090_0000u64, 0x8000_0000u64),
        0x0085_c000u64 >= 0x0080_0000u64 && 0x0085_c000u64 < 0x0090_0000u64,
{
}

pub proof fn lemma_align_above_floor_aligned(raw_start: u64, floor: u64)
    requires
        (floor % PAGE_SIZE) == 0u64,
    ensures
        align_floor_clamped_spec(raw_start, floor) >= (floor as int),
        (align_floor_clamped_spec(raw_start, floor) % (PAGE_SIZE as int)) == 0,
{
}

pub fn check_overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> (res: bool)
    ensures
        res == overlaps_spec(a_start, a_end, b_start, b_end),
{
    a_start < a_end && b_start < b_end && a_start < b_end && b_start < a_end
}

} // verus!

fn main() {}
