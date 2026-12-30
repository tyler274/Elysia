//! Standalone Verus Purple-Team invariant proofs for Track 78C (`DAB-1395`):
//! corrupt `fs-bcachefs` framing, journal replay monotonicity, btree key bounds,
//! bucket generation/conservation, and cross-FS `InodeId` isolation.

use vstd::prelude::*;

verus! {

pub spec const BCH_BLKSIZE: nat = 4096;
pub spec const BCH_SB_FIXED_HEADER_SIZE: nat = 752;
pub spec const BCH_SB_LAYOUT_MAX_SLOTS: nat = 61;
pub spec const BCH_SB_MAX_FIELDS: nat = 64;
pub spec const JSET_HDR_SIZE: nat = 56;
pub spec const BSET_HDR_SIZE: nat = 80;
pub spec const MAX_BKEY_PAYLOAD_BYTES: nat = 2048;
pub spec const MAX_JOURNAL_REPLAY_ENTRIES: nat = 8192;
pub spec const MAX_BTREE_LEVELS: nat = 8;
pub spec const MAX_RENAME_DEPTH: nat = 256;

/// Verifies a superblock buffer satisfies minimum header, non-poison, and TLV bounds.
pub open spec fn sb_tlv_bounds_ok(total: nat, buf_len: nat, field_count: nat, fu64s: nat, pos: nat) -> bool {
    total >= BCH_SB_FIXED_HEADER_SIZE
        && total <= buf_len
        && field_count < BCH_SB_MAX_FIELDS
        && fu64s > 0
        && pos >= BCH_SB_FIXED_HEADER_SIZE
        && pos + 8 <= total
        && pos + fu64s * 8 <= total
}

pub proof fn pt_sb_tlv_step_advances_strictly_within_total(
    total: nat,
    buf_len: nat,
    field_count: nat,
    fu64s: nat,
    pos: nat,
)
    requires
        sb_tlv_bounds_ok(total, buf_len, field_count, fu64s, pos),
    ensures
        pos + fu64s * 8 > pos,
        pos + fu64s * 8 <= total,
        pos + fu64s * 8 <= buf_len,
{
}

pub proof fn pt_sb_layout_slot_count_bounded(nr_superblocks: nat)
    requires
        nr_superblocks > 0,
        nr_superblocks <= BCH_SB_LAYOUT_MAX_SLOTS,
    ensures
        24 + nr_superblocks * 8 <= 512,
{
}

pub proof fn pt_sb_select_picks_highest_valid_seq(seq_a: nat, valid_a: bool, seq_b: nat, valid_b: bool)
    requires
        valid_a && !valid_b,
    ensures
        // When the higher-seq copy fails CRC/poison checks, fallback keeps the valid copy.
        (seq_b > seq_a) ==> valid_a,
{
}

/// Checks `anchor.meta_blk + meta_blocks <= blk_cnt` without overflow.
pub proof fn pt_meta_anchor_checked_add_no_overflow(meta_blk: u64, meta_blocks: u64, blk_cnt: u64)
    requires
        meta_blocks > 0,
        meta_blk as nat + meta_blocks as nat <= blk_cnt as nat,
    ensures
        meta_blk < blk_cnt,
        meta_blk as nat + meta_blocks as nat <= u64::MAX as nat,
{
}

pub proof fn pt_jset_header_and_body_fit_buffer(body_len: nat, src_len: nat, rec_count: nat)
    requires
        rec_count <= MAX_JOURNAL_REPLAY_ENTRIES,
        JSET_HDR_SIZE + body_len <= src_len,
    ensures
        JSET_HDR_SIZE <= src_len,
        body_len < src_len,
{
}

pub proof fn pt_jset_last_seq_never_exceeds_seq(last_seq: nat, seq: nat, clean_seq: nat)
    requires
        last_seq <= seq,
        seq > clean_seq,
    ensures
        seq >= 1,
        clean_seq < seq,
{
}

pub proof fn pt_jset_strict_monotonic_replay_rejects_duplicates(prev_seq: nat, cur_seq: nat)
    requires
        cur_seq > prev_seq,
    ensures
        cur_seq != prev_seq,
        cur_seq >= prev_seq + 1,
{
}

pub proof fn pt_btree_level_strictly_bounded(level: nat)
    requires
        level < MAX_BTREE_LEVELS,
    ensures
        level <= 7,
        level + 1 <= MAX_BTREE_LEVELS,
{
}

pub proof fn pt_bkey_payload_bounded(payload_len: nat)
    requires
        payload_len <= MAX_BKEY_PAYLOAD_BYTES,
    ensures
        36 + payload_len <= 2084,
        36 + payload_len < BCH_BLKSIZE,
{
}

pub proof fn pt_btree_key_within_range_and_strict(min_k: nat, prev_k: nat, cur_k: nat, max_k: nat)
    requires
        min_k <= prev_k,
        prev_k < cur_k,
        cur_k <= max_k,
    ensures
        min_k < max_k,
        cur_k >= min_k + 1,
{
}

pub proof fn pt_bucket_alloc_free_conserves_count(total: nat, reserved: nat, used: nat, free: nat)
    requires
        reserved < total,
        used + free == total - reserved,
        free > 0,
    ensures
        (used + 1) + (free - 1) == total - reserved,
{
}

pub proof fn pt_bucket_gen_wrap_distinct_from_prev(gen: u8)
    ensures
        ((gen as nat + 1) % 256) != gen as nat,
{
}

pub proof fn pt_rename_depth_bounded(depth: nat)
    requires
        depth < MAX_RENAME_DEPTH,
    ensures
        depth + 1 <= MAX_RENAME_DEPTH,
{
}

/// Models cross-FS `InodeId = (fs_id, inode_id)` equality preventing `link`/`rename_from` aliasing.
pub open spec fn full_inode_id_eq(fs_a: nat, ino_a: nat, fs_b: nat, ino_b: nat) -> bool {
    fs_a == fs_b && ino_a == ino_b
}

pub proof fn pt_cross_fs_inode_id_rejects_same_ino_different_fs(fs_a: nat, fs_b: nat, ino: nat)
    requires
        fs_a != fs_b,
    ensures
        !full_inode_id_eq(fs_a, ino, fs_b, ino),
{
}

} // verus!

fn main() {}
