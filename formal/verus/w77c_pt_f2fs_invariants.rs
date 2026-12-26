use vstd::prelude::*;

verus! {

pub const F2FS_BLKSIZE: u64 = 4096;
pub const F2FS_SB_SIZE: u64 = 3072;
pub const F2FS_BLOCKS_PER_SEG: u64 = 512;
pub const CP_OFF_BITMAP: u64 = 192;
pub const MAX_XATTR_ENTRIES: u64 = 256;
pub const SIT_ENTRY_SIZE: u64 = 74;

pub open spec fn spec_sb_len_valid(len: u64) -> bool {
    len >= F2FS_SB_SIZE
}

pub open spec fn spec_cp_csum_offset_valid(off: u64) -> bool {
    off >= CP_OFF_BITMAP && off <= F2FS_BLKSIZE - 4
}

pub open spec fn spec_cp_bitmap_end_valid(sit_bytes: u64, nat_bytes: u64, csum_off: u64) -> bool {
    let total = (sit_bytes as int) + (nat_bytes as int);
    let end = (CP_OFF_BITMAP as int) + total;
    total <= (u32::MAX as int) && end <= (csum_off as int)
}

pub open spec fn spec_cp_pack_total_valid(total: u64) -> bool {
    total >= 2 && total <= F2FS_BLOCKS_PER_SEG
}

pub open spec fn spec_cp_block_counts_valid(valid: u64, user: u64, main_blks: u64) -> bool {
    valid <= user && user <= main_blks
}

pub open spec fn spec_sit_set_valid_step(count: u64, cur_bit: bool, next_bit: bool) -> Option<u64> {
    if cur_bit == next_bit {
        Some(count)
    } else if next_bit {
        if count >= F2FS_BLOCKS_PER_SEG {
            None
        } else {
            Some((count + 1) as u64)
        }
    } else {
        if count == 0 {
            None
        } else {
            Some((count - 1) as u64)
        }
    }
}

pub open spec fn spec_xattr_count_valid(count: u64) -> bool {
    count <= MAX_XATTR_ENTRIES
}

pub open spec fn spec_seg_off_valid(segno: u64, seg_count_main: u64, blkoff: u64) -> bool {
    segno < seg_count_main && blkoff < F2FS_BLOCKS_PER_SEG
}

pub open spec fn spec_memfd_quota_step(cur: u64, limit: u64, delta: u64, grow: bool) -> Option<u64> {
    if grow {
        if (cur as int) + (delta as int) > (limit as int) {
            None
        } else {
            Some((cur + delta) as u64)
        }
    } else {
        if delta > cur {
            None
        } else {
            Some((cur - delta) as u64)
        }
    }
}

proof fn f2fs_sb_short_buffer_rejected(len: u64)
    requires
        len < F2FS_SB_SIZE,
    ensures
        !spec_sb_len_valid(len),
{
}

proof fn f2fs_cp_csum_offset_bounds_exact(off: u64)
    ensures
        spec_cp_csum_offset_valid(off) <==> (off >= CP_OFF_BITMAP && off <= F2FS_BLKSIZE - 4),
{
}

proof fn f2fs_cp_bitmap_overflow_rejected(sit_bytes: u64, nat_bytes: u64, csum_off: u64)
    requires
        (sit_bytes as int) + (nat_bytes as int) > (u32::MAX as int),
    ensures
        !spec_cp_bitmap_end_valid(sit_bytes, nat_bytes, csum_off),
{
}

proof fn f2fs_cp_bitmap_past_csum_rejected(sit_bytes: u64, nat_bytes: u64, csum_off: u64)
    requires
        (CP_OFF_BITMAP as int) + (sit_bytes as int) + (nat_bytes as int) > (csum_off as int),
    ensures
        !spec_cp_bitmap_end_valid(sit_bytes, nat_bytes, csum_off),
{
}

proof fn f2fs_cp_pack_total_rejects_tiny_or_oversized(total: u64)
    requires
        total < 2 || total > F2FS_BLOCKS_PER_SEG,
    ensures
        !spec_cp_pack_total_valid(total),
{
}

proof fn f2fs_cp_block_counts_transitive(valid: u64, user: u64, main_blks: u64)
    requires
        spec_cp_block_counts_valid(valid, user, main_blks),
    ensures
        valid <= main_blks,
{
}

proof fn f2fs_sit_set_valid_idempotent(count: u64, bit: bool)
    ensures
        spec_sit_set_valid_step(count, bit, bit) == Some(count),
{
}

proof fn f2fs_sit_set_valid_preserves_range(count: u64, cur: bool, next: bool, new_count: u64)
    requires
        count <= F2FS_BLOCKS_PER_SEG,
        spec_sit_set_valid_step(count, cur, next) == Some(new_count),
    ensures
        new_count <= F2FS_BLOCKS_PER_SEG,
{
}

proof fn f2fs_sit_clear_at_zero_rejected()
    ensures
        spec_sit_set_valid_step(0, true, false).is_none(),
{
}

proof fn f2fs_sit_set_at_max_rejected()
    ensures
        spec_sit_set_valid_step(F2FS_BLOCKS_PER_SEG, false, true).is_none(),
{
}

proof fn f2fs_xattr_count_cap_enforced(count: u64)
    requires
        count > MAX_XATTR_ENTRIES,
    ensures
        !spec_xattr_count_valid(count),
{
}

proof fn f2fs_seg_off_rejects_oob(segno: u64, seg_count_main: u64, blkoff: u64)
    requires
        segno >= seg_count_main || blkoff >= F2FS_BLOCKS_PER_SEG,
    ensures
        !spec_seg_off_valid(segno, seg_count_main, blkoff),
{
}

proof fn memfd_quota_grow_preserves_limit(cur: u64, limit: u64, delta: u64, next: u64)
    requires
        spec_memfd_quota_step(cur, limit, delta, true) == Some(next),
    ensures
        next <= limit,
        next >= cur,
{
}

proof fn memfd_quota_shrink_never_underflows(cur: u64, limit: u64, delta: u64, next: u64)
    requires
        spec_memfd_quota_step(cur, limit, delta, false) == Some(next),
    ensures
        next <= cur,
        delta <= cur,
{
}

} // verus!

fn main() {}
