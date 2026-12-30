//! Standalone Verus invariants for `DAB-3450` (`M52.3`):
//! - FAT32 entry encoding preserves the reserved upper 4 bits while masking cluster indices.
//! - FAT32 `FSInfo` updates require all three canonical signatures.
//! - `virtio-fs` read-only mounts reject `FUSE_WRITE` unconditionally.
//! - `virtio-fs` mount tag length bounds (`1..=36`).
//! - `socket-desc` `AF_INET` + `SOCK_DGRAM` accepts only protocol `0` or `IPPROTO_UDP` (`17`).

use vstd::prelude::*;

verus! {

pub const VIRTIO_FS_MAX_TAG_LEN: usize = 36;
pub const FUSE_WRITE: u32 = 16;
pub const MAX_FUSE_PAYLOAD_BYTES: u32 = 1_048_576;
pub const FUSE_IN_HEADER_LEN: usize = 40;
pub const AF_INET: i32 = 2;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_UDP: i32 = 17;
pub const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
pub const FSINFO_STRUC_SIG: u32 = 0x6141_7272;
pub const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;

pub fn fat32_encode_next(prev_raw: u32, next_cluster: u32) -> (out: u32)
    ensures
        (out & 0xF000_0000u32) == (prev_raw & 0xF000_0000u32),
        (out & 0x0FFF_FFFFu32) == (next_cluster & 0x0FFF_FFFFu32),
{
    let high = prev_raw & 0xF000_0000u32;
    let low = next_cluster & 0x0FFF_FFFFu32;
    let out = high | low;
    assert(((high | low) & 0xF000_0000u32) == (prev_raw & 0xF000_0000u32)) by (bit_vector)
        requires
            high == (prev_raw & 0xF000_0000u32),
            low == (next_cluster & 0x0FFF_FFFFu32),
    ;
    assert(((high | low) & 0x0FFF_FFFFu32) == (next_cluster & 0x0FFF_FFFFu32)) by (bit_vector)
        requires
            high == (prev_raw & 0xF000_0000u32),
            low == (next_cluster & 0x0FFF_FFFFu32),
    ;
    out
}

pub fn fsinfo_signatures_valid(lead: u32, struc: u32, trail: u32) -> (ok: bool)
    ensures
        ok <==> (lead == FSINFO_LEAD_SIG && struc == FSINFO_STRUC_SIG && trail == FSINFO_TRAIL_SIG),
{
    lead == FSINFO_LEAD_SIG && struc == FSINFO_STRUC_SIG && trail == FSINFO_TRAIL_SIG
}

pub fn virtio_fs_ro_allows(opcode: u32, read_only: bool) -> (allowed: bool)
    ensures
        read_only && opcode == FUSE_WRITE ==> !allowed,
{
    !(read_only && opcode == FUSE_WRITE)
}

pub fn virtio_fs_tag_len_ok(len: usize) -> (ok: bool)
    ensures
        ok <==> (len >= 1 && len <= VIRTIO_FS_MAX_TAG_LEN),
{
    len >= 1 && len <= VIRTIO_FS_MAX_TAG_LEN
}

pub fn inet_dgram_protocol_ok(domain: i32, sock_type: i32, protocol: i32) -> (ok: bool)
    ensures
        ok ==> (domain == AF_INET && sock_type == SOCK_DGRAM && (protocol == 0 || protocol == IPPROTO_UDP)),
{
    domain == AF_INET && sock_type == SOCK_DGRAM && (protocol == 0 || protocol == IPPROTO_UDP)
}

pub proof fn prove_m52_3_constants()
    ensures
        VIRTIO_FS_MAX_TAG_LEN == 36,
        FUSE_IN_HEADER_LEN == 40,
        MAX_FUSE_PAYLOAD_BYTES == 1_048_576,
        IPPROTO_UDP == 17,
{
}

} // verus!

fn main() {}
