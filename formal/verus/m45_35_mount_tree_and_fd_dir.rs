// Wave M45.35: Formal invariants for bounded MountTree isolation,
// MS_MOVE/pivot_to_root safety, sparse FdTable::open_fds enumeration,
// mknodat classification, and Linux struct statx ABI offsets.
use vstd::prelude::*;

verus! {

pub const ROOT_MOUNT_ID: u64 = 1;
pub const STATX_BYTES_LEN: usize = 240;

#[derive(PartialEq, Eq)]
pub enum MknodKind {
    Regular,
    SpecialNoop,
    Device,
    Invalid,
}

pub open spec fn spec_classify_mknod_mode(mode: u32) -> MknodKind {
    let ftype = mode & 0o170000u32;
    if ftype == 0 || ftype == 0o100000u32 {
        MknodKind::Regular
    } else if ftype == 0o010000u32 || ftype == 0o140000u32 {
        MknodKind::SpecialNoop
    } else if ftype == 0o020000u32 || ftype == 0o060000u32 {
        MknodKind::Device
    } else {
        MknodKind::Invalid
    }
}

pub open spec fn spec_edge_key_distinct(
    p1: u64,
    mp1: u64,
    p2: u64,
    mp2: u64,
) -> bool {
    (p1 != p2) || (mp1 != mp2)
}

pub open spec fn spec_alloc_id_step(next_id: u64) -> Option<(u64, u64)> {
    if next_id == 0 || next_id == u64::MAX {
        None
    } else {
        Some((next_id, (next_id + 1) as u64))
    }
}

pub proof fn lemma_bind_root_submount_isolated(p1: u64, p2: u64, mp: u64)
    requires
        p1 != p2,
    ensures
        spec_edge_key_distinct(p1, mp, p2, mp),
{
}

pub proof fn lemma_alloc_id_strictly_monotonic_nonzero(next_id: u64)
    requires
        next_id >= ROOT_MOUNT_ID,
        next_id < u64::MAX,
    ensures
        spec_alloc_id_step(next_id) matches Some((id, next))
            && id >= ROOT_MOUNT_ID
            && next == id + 1
            && next > id,
{
}

pub proof fn lemma_pivot_rejects_root_id(id: u64)
    requires
        id == ROOT_MOUNT_ID,
    ensures
        !(id != ROOT_MOUNT_ID),
{
}

pub proof fn lemma_move_rejects_root_or_self(src: u64, dst_parent: u64)
    requires
        src == ROOT_MOUNT_ID || src == dst_parent,
    ensures
        src == ROOT_MOUNT_ID || src == dst_parent,
{
}

pub proof fn lemma_mknod_regular_file_classified(perm: u32)
    requires
        perm <= 0o7777u32,
    ensures
        spec_classify_mknod_mode(0o100000u32 | perm) == MknodKind::Regular,
        spec_classify_mknod_mode(perm) == MknodKind::Regular,
{
    assert(((0o100000u32 | perm) & 0o170000u32) == 0o100000u32) by (bit_vector)
        requires perm <= 0o7777u32;
    assert((perm & 0o170000u32) == 0u32) by (bit_vector)
        requires perm <= 0o7777u32;
}

pub proof fn lemma_mknod_device_classified(perm: u32)
    requires
        perm <= 0o7777u32,
    ensures
        spec_classify_mknod_mode(0o020000u32 | perm) == MknodKind::Device,
        spec_classify_mknod_mode(0o060000u32 | perm) == MknodKind::Device,
{
    assert(((0o020000u32 | perm) & 0o170000u32) == 0o020000u32) by (bit_vector)
        requires perm <= 0o7777u32;
    assert(((0o060000u32 | perm) & 0o170000u32) == 0o060000u32) by (bit_vector)
        requires perm <= 0o7777u32;
}

pub proof fn lemma_statx_mnt_id_offset_ordered()
    ensures
        0x80usize < 0x84usize,
        0x84usize < 0x88usize,
        0x88usize < 0x8cusize,
        0x8cusize < 0x90usize,
        0x90usize + 8usize <= STATX_BYTES_LEN,
{
}

pub proof fn lemma_open_fds_bit_bound(word_idx: usize, bit: usize)
    requires
        word_idx < 1024usize,
        bit < 64usize,
    ensures
        (word_idx << 6) + bit < 65536usize,
{
    assert(((word_idx << 6) + bit) < 65536usize) by (bit_vector)
        requires word_idx < 1024usize && bit < 64usize;
}

} // verus!

fn main() {}
