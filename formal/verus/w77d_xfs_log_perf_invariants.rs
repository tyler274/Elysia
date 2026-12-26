use vstd::prelude::*;

verus! {

pub spec const XLOG_REC_HEADER_SIZE: u64 = 32;
pub spec const XLOG_CRC_OFFSET: u64 = 24;
pub spec const XFS_SB_SECTOR_SIZE: u64 = 512;
pub spec const XFS_DINODE_SIZE_V3: u64 = 512;
pub spec const XFS_DINODE_CRC_OFFSET: u64 = 100;
pub spec const XFS_MAX_NAME_LEN: u64 = 255;

proof fn lemma_xlog_crc_field_within_header()
    ensures
        XLOG_CRC_OFFSET + 4u64 <= XLOG_REC_HEADER_SIZE,
        XLOG_REC_HEADER_SIZE == 32u64,
{
}

proof fn lemma_xlog_frame_len_no_overflow(payload_len: u32)
    ensures
        XLOG_REC_HEADER_SIZE + (payload_len as u64) <= 4_294_967_327u64,
        XLOG_REC_HEADER_SIZE + (payload_len as u64) >= XLOG_REC_HEADER_SIZE,
{
}

proof fn lemma_xlog_strict_lsn_monotonic_3(l0: u64, l1: u64, l2: u64)
    requires
        l0 < l1,
        l1 < l2,
    ensures
        l0 < l2,
{
}

proof fn lemma_xlog_replay_suffix_partition_3(l0: u64, l1: u64, l2: u64, cp: u64)
    requires
        l0 < l1,
        l1 < l2,
    ensures
        l0 > cp ==> (l1 > cp && l2 > cp),
        l1 > cp ==> l2 > cp,
        l2 <= cp ==> (l0 <= cp && l1 <= cp && l2 <= cp),
{
}

proof fn lemma_xlog_replay_count_exact_3(l0: u64, l1: u64, l2: u64, cp: u64)
    requires
        l0 < l1,
        l1 < l2,
    ensures
        ({
            let start: int = if l0 > cp {
                0
            } else if l1 > cp {
                1
            } else if l2 > cp {
                2
            } else {
                3
            };
            let count: int = (if l0 > cp { 1int } else { 0int })
                + (if l1 > cp { 1int } else { 0int })
                + (if l2 > cp { 1int } else { 0int });
            3 - start == count
        }),
{
}

proof fn lemma_xlog_replay_idempotent_at_tip(l0: u64, l1: u64, l2: u64)
    requires
        l0 < l1,
        l1 < l2,
    ensures
        !(l0 > l2) && !(l1 > l2) && !(l2 > l2),
{
}

proof fn lemma_ag_alloc_conserves_total(
    ag_len: u64,
    meta: u64,
    used: u64,
    free: u64,
    delta: u64,
)
    requires
        (meta as nat) + (used as nat) + (free as nat) == (ag_len as nat),
        delta <= free,
    ensures
        (meta as nat) + ((used as nat) + (delta as nat)) + ((free as nat) - (delta as nat))
            == (ag_len as nat),
{
}

proof fn lemma_ag_free_conserves_total(
    ag_len: u64,
    meta: u64,
    used: u64,
    free: u64,
    delta: u64,
)
    requires
        (meta as nat) + (used as nat) + (free as nat) == (ag_len as nat),
        delta <= used,
    ensures
        (meta as nat) + ((used as nat) - (delta as nat)) + ((free as nat) + (delta as nat))
            == (ag_len as nat),
{
}

proof fn lemma_ag_alloc_then_free_roundtrips(
    ag_len: u64,
    meta: u64,
    used: u64,
    free: u64,
    delta: u64,
)
    requires
        (meta as nat) + (used as nat) + (free as nat) == (ag_len as nat),
        delta <= free,
    ensures
        ((used as nat) + (delta as nat)) - (delta as nat) == (used as nat),
        ((free as nat) - (delta as nat)) + (delta as nat) == (free as nat),
{
}

proof fn lemma_dinode_v3_crc_field_in_bounds()
    ensures
        XFS_DINODE_CRC_OFFSET + 4u64 <= XFS_DINODE_SIZE_V3,
        152u64 + 8u64 <= XFS_DINODE_SIZE_V3,
{
}

proof fn lemma_xfs_name_len_fits_u8(len: u64)
    requires
        len >= 1u64,
        len <= XFS_MAX_NAME_LEN,
    ensures
        len <= 255u64,
{
}

proof fn lemma_xlog_header_offsets_disjoint()
    ensures
        4u64 <= 8u64 && 8u64 <= 16u64 && 16u64 <= 20u64 && 20u64 <= 24u64 && 24u64 + 4u64 <= 32u64,
{
}

fn main() {}

} // verus!
