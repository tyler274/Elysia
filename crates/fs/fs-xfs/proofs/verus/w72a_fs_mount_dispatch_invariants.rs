// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Model-bound Verus invariants for Wave 72 Track 72A (DAB-761, DAB-1213):
// Multi-FS Mount & Metadata Hardening (XFS, NFS, CephFS, NTFS, exFAT).

use vstd::prelude::*;

verus! {

pub const XFS_MIN_BLOCKSIZE: u32 = 1024;
pub const XFS_MAX_BLOCKSIZE: u32 = 65536;
pub const XFS_MIN_SECTSIZE: u16 = 512;
pub const XFS_MAX_INODESIZE: u16 = 2048;
pub const XFS_POISON_U32: u32 = 0xFFFF_FFFF;
pub const XFS_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MAX_EXFAT_CLUSTER_COUNT: u32 = 0xFFFF_FFF5;
pub const NTFS_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const CEPH_POISON_U32: u32 = 0xFFFF_FFFF;
pub const CEPH_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

pub open spec fn xfs_sb_geom_valid(
    blocksize: u32,
    sectsize: u16,
    inodesize: u16,
    agcount: u32,
    agblocks: u32,
    dblocks: u64,
    logblocks: u32,
    rootino: u64,
    fdblocks: u64,
    icount: u64,
    ifree: u64,
) -> bool {
    blocksize >= XFS_MIN_BLOCKSIZE
        && blocksize <= XFS_MAX_BLOCKSIZE
        && sectsize >= XFS_MIN_SECTSIZE
        && (sectsize as u32) <= blocksize
        && inodesize >= 512
        && inodesize <= XFS_MAX_INODESIZE
        && (inodesize as u32) <= blocksize
        && agcount > 0
        && agcount != XFS_POISON_U32
        && agblocks >= 16
        && agblocks != XFS_POISON_U32
        && dblocks > 0
        && dblocks != XFS_POISON_U64
        && dblocks <= (agcount as int) * (agblocks as int)
        && logblocks != XFS_POISON_U32
        && (logblocks as u64) < dblocks
        && rootino > 0
        && rootino != XFS_POISON_U64
        && fdblocks <= dblocks
        && ifree <= icount
}

pub open spec fn exfat_vbr_valid(
    fat_offset: u32,
    fat_length: u32,
    number_of_fats: u8,
    cluster_heap_offset: u32,
    cluster_count: u32,
    first_cluster_of_root: u32,
) -> bool {
    number_of_fats >= 1
        && number_of_fats <= 2
        && cluster_count >= 2
        && cluster_count <= MAX_EXFAT_CLUSTER_COUNT
        && fat_offset >= 24
        && fat_length >= 1
        && (fat_offset as int) + (fat_length as int) * (number_of_fats as int)
            <= (cluster_heap_offset as int)
        && first_cluster_of_root >= 2
        && (first_cluster_of_root as int) < (cluster_count as int) + 2
}

pub open spec fn ntfs_mft_mirror_valid(total_clusters: u64, mft_lcn: u64, mft_mirror_lcn: u64) -> bool {
    total_clusters > 0
        && mft_lcn != NTFS_POISON_U64
        && mft_lcn < total_clusters
        && mft_mirror_lcn != NTFS_POISON_U64
        && mft_mirror_lcn < total_clusters
}

pub open spec fn nfs3_io_range_valid(offset: u64, count: u32, stable: u32) -> bool {
    (offset as int) + (count as int) <= u64::MAX && stable <= 2
}

pub open spec fn ceph_cap_req_valid(client_id: u64, requested: u8) -> bool {
    client_id > 0 && client_id != CEPH_POISON_U64 && requested > 0 && (requested & !0x07u8) == 0
}

pub proof fn lemma_xfs_inopblock_nonzero_and_no_div_zero(
    blocksize: u32,
    sectsize: u16,
    inodesize: u16,
    agcount: u32,
    agblocks: u32,
    dblocks: u64,
    logblocks: u32,
    rootino: u64,
    fdblocks: u64,
    icount: u64,
    ifree: u64,
)
    requires
        xfs_sb_geom_valid(
            blocksize, sectsize, inodesize, agcount, agblocks, dblocks, logblocks, rootino, fdblocks,
            icount, ifree,
        ),
    ensures
        inodesize > 0,
        blocksize / (inodesize as u32) >= 1,
        rootino != XFS_POISON_U64,
        dblocks != XFS_POISON_U64,
{
    assert(inodesize >= 512);
    assert((inodesize as u32) <= blocksize);
    assert(blocksize / (inodesize as u32) >= 1) by (nonlinear_arith)
        requires
            inodesize >= 512,
            (inodesize as u32) <= blocksize;
}

pub proof fn lemma_exfat_cluster_end_no_u32_overflow(
    fat_offset: u32,
    fat_length: u32,
    number_of_fats: u8,
    cluster_heap_offset: u32,
    cluster_count: u32,
    first_cluster_of_root: u32,
)
    requires
        exfat_vbr_valid(
            fat_offset, fat_length, number_of_fats, cluster_heap_offset, cluster_count,
            first_cluster_of_root,
        ),
    ensures
        (cluster_count as int) + 2 <= 0xFFFF_FFF7,
        (cluster_count as int) + 2 <= u32::MAX,
        cluster_count != 0xFFFF_FFFF,
        (fat_offset as int) + (fat_length as int) * (number_of_fats as int)
            <= (cluster_heap_offset as int),
{
    assert(cluster_count <= MAX_EXFAT_CLUSTER_COUNT);
    assert(MAX_EXFAT_CLUSTER_COUNT == 0xFFFF_FFF5);
}

pub proof fn lemma_exfat_poison_cluster_count_rejected(
    fat_offset: u32,
    fat_length: u32,
    number_of_fats: u8,
    cluster_heap_offset: u32,
    first_cluster_of_root: u32,
)
    ensures
        !exfat_vbr_valid(
            fat_offset, fat_length, number_of_fats, cluster_heap_offset, 0xFFFF_FFFFu32,
            first_cluster_of_root,
        ),
        !exfat_vbr_valid(
            fat_offset, fat_length, number_of_fats, cluster_heap_offset, 0xFFFF_FFFEu32,
            first_cluster_of_root,
        ),
        !exfat_vbr_valid(
            fat_offset, fat_length, number_of_fats, cluster_heap_offset, 0xFFFF_FFF7u32,
            first_cluster_of_root,
        ),
{
}

pub proof fn lemma_ntfs_mirror_poison_and_oob_rejected(total_clusters: u64, mft_lcn: u64)
    ensures
        !ntfs_mft_mirror_valid(total_clusters, mft_lcn, NTFS_POISON_U64),
        !ntfs_mft_mirror_valid(total_clusters, mft_lcn, total_clusters),
        !ntfs_mft_mirror_valid(0, mft_lcn, 0),
{
}

pub proof fn lemma_nfs3_io_range_no_wrap(offset: u64, count: u32, stable: u32)
    requires
        nfs3_io_range_valid(offset, count, stable),
    ensures
        (offset as int) + (count as int) <= u64::MAX,
        stable <= 2,
{
}

pub proof fn lemma_nfs3_wrap_rejected(count: u32, stable: u32)
    requires
        count > 0,
    ensures
        !nfs3_io_range_valid(u64::MAX, count, stable),
{
}

pub proof fn lemma_ceph_poison_and_reserved_caps_rejected(client_id: u64, requested: u8)
    ensures
        !ceph_cap_req_valid(0, requested),
        !ceph_cap_req_valid(CEPH_POISON_U64, requested),
        !ceph_cap_req_valid(client_id, 0),
        !ceph_cap_req_valid(client_id, 0x08u8),
        !ceph_cap_req_valid(client_id, 0xFFu8),
{
    assert((0x08u8 & !0x07u8) != 0) by (bit_vector);
    assert((0xFFu8 & !0x07u8) != 0) by (bit_vector);
}

pub proof fn lemma_ceph_valid_cap_subset(client_id: u64, requested: u8)
    requires
        ceph_cap_req_valid(client_id, requested),
    ensures
        requested <= 0x07u8,
        client_id != 0,
        client_id != CEPH_POISON_U64,
{
    assert((requested & !0x07u8) == 0) by (bit_vector)
        requires
            (requested & !0x07u8) == 0;
    assert(requested <= 0x07u8) by (bit_vector)
        requires
            (requested & !0x07u8) == 0;
}

pub proof fn lemma_non_vacuity_all_valid_witnesses()
    ensures
        xfs_sb_geom_valid(4096, 512, 512, 2, 1024, 2048, 0, 128, 2040, 64, 63),
        exfat_vbr_valid(24, 1, 1, 25, 16, 2),
        ntfs_mft_mirror_valid(128, 2, 2),
        nfs3_io_range_valid(4096, 1024, 2),
        ceph_cap_req_valid(1, 0x07u8),
{
    assert((0x07u8 & !0x07u8) == 0) by (bit_vector);
}

pub proof fn lemma_xfs_poison_and_oob_rejected()
    ensures
        !xfs_sb_geom_valid(0, 512, 512, 2, 1024, 2048, 0, 128, 2040, 64, 63),
        !xfs_sb_geom_valid(4096, 512, 512, 2, 1024, 4096, 0, 128, 2040, 64, 63),
        !xfs_sb_geom_valid(4096, 512, 512, 2, 1024, 2048, 0, XFS_POISON_U64, 2040, 64, 63),
        !xfs_sb_geom_valid(4096, 512, 512, 2, 1024, 2048, XFS_POISON_U32, 128, 2040, 64, 63),
        !xfs_sb_geom_valid(4096, 512, 512, 2, 1024, 2048, 0, 128, 2040, 64, 65),
{
}

fn main() {}

} // verus!
