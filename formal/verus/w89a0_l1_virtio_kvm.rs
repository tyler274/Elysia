// Standalone Verus model for Wave 89 Track 89A-0b (`DAB-1586`):
// `elysia-virtio-fs` split virtqueue + FUSE bounds,
// `elysia-virtio-vsock` credit flow control + header bounds,
// and `/dev/kvm` parity bounds (`MAX_CPUID_ENTRIES`, `MAX_MSR_ENTRIES`,
// `MAX_IOEVENTFDS`, `MAX_IRQFDS`).

use vstd::prelude::*;

verus! {

pub const VIRTQ_MIN_SIZE: u16 = 2;
pub const VIRTQ_MAX_SIZE: u16 = 32768;
pub const VIRTIO_FS_MAX_TAG_LEN: usize = 36;
pub const FUSE_IN_HEADER_LEN: usize = 40;
pub const FUSE_OUT_HEADER_LEN: usize = 16;
pub const MAX_FUSE_PAYLOAD_BYTES: u32 = 1048576;
pub const VSOCK_HDR_LEN: usize = 44;
pub const MAX_VSOCK_PKT_BYTES: u32 = 65536;
pub const MAX_CPUID_ENTRIES: usize = 128;
pub const MAX_MSR_ENTRIES: usize = 128;
pub const MAX_IOEVENTFDS: usize = 64;
pub const MAX_IRQFDS: usize = 64;
pub const MAX_IRQCHIP_GSI: usize = 24;

pub open spec fn is_valid_virtq_size(sz: u16) -> bool {
    sz >= VIRTQ_MIN_SIZE
        && sz <= VIRTQ_MAX_SIZE
        && (sz & ((sz - 1) as u16)) == 0
}

pub open spec fn is_valid_pending(avail: u16, last_avail: u16, sz: u16) -> bool {
    let pending = ((avail as int) - (last_avail as int)) % 65536;
    0 <= pending && pending <= (sz as int)
}

pub proof fn lemma_virtq_min_max_valid()
    ensures
        is_valid_virtq_size(VIRTQ_MIN_SIZE),
        is_valid_virtq_size(VIRTQ_MAX_SIZE),
        !is_valid_virtq_size(0u16),
        !is_valid_virtq_size(3u16),
{
    assert((2u16 & 1u16) == 0u16) by (bit_vector);
    assert((32768u16 & 32767u16) == 0u16) by (bit_vector);
    assert((3u16 & 2u16) != 0u16) by (bit_vector);
}

pub proof fn lemma_fuse_header_bounds(len: u32)
    requires
        len >= FUSE_IN_HEADER_LEN as u32,
        len <= (FUSE_IN_HEADER_LEN as u32) + MAX_FUSE_PAYLOAD_BYTES,
    ensures
        len >= 40u32,
        len <= 1048616u32,
{
}

pub proof fn lemma_fuse_out_header_bounds(len: u32)
    requires
        len >= FUSE_OUT_HEADER_LEN as u32,
        len <= (FUSE_OUT_HEADER_LEN as u32) + MAX_FUSE_PAYLOAD_BYTES,
    ensures
        len >= 16u32,
        len <= 1048592u32,
{
}

pub proof fn lemma_vsock_credit_safe(buf_alloc: u32, in_flight: u32, req: u32)
    requires
        in_flight <= buf_alloc,
        req <= buf_alloc - in_flight,
        req <= MAX_VSOCK_PKT_BYTES,
    ensures
        in_flight + req <= buf_alloc,
        req <= 65536u32,
{
}

pub proof fn lemma_vsock_hdr_and_tag_bounds()
    ensures
        VSOCK_HDR_LEN == 44usize,
        VIRTIO_FS_MAX_TAG_LEN == 36usize,
{
}

pub proof fn lemma_kvm_ioevent_len_valid(len: u32)
    requires
        len == 0u32 || len == 1u32 || len == 2u32 || len == 4u32 || len == 8u32,
    ensures
        len <= 8u32,
{
}

pub proof fn lemma_kvm_table_caps()
    ensures
        MAX_CPUID_ENTRIES == 128usize,
        MAX_MSR_ENTRIES == 128usize,
        MAX_IOEVENTFDS == 64usize,
        MAX_IRQFDS == 64usize,
        MAX_IRQCHIP_GSI == 24usize,
{
}

pub proof fn lemma_absorbing_fault_latch(word: u64)
    requires
        (word & 2u64) != 0u64,
    ensures
        (((word & !1u64) | 2u64) & 2u64) != 0u64,
        (((word & !1u64) | 2u64) & 1u64) == 0u64,
{
    assert((((word & !1u64) | 2u64) & 2u64) != 0u64) by (bit_vector);
    assert((((word & !1u64) | 2u64) & 1u64) == 0u64) by (bit_vector);
}

fn main() {}

} // verus!
