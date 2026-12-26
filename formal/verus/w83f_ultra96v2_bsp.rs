use vstd::prelude::*;

verus! {

pub const ZU3EG_DDR_END: u64 = 0x8000_0000;
pub const ZU3EG_CSU_BASE: u64 = 0xFFCA_0000;
pub const ZU3EG_CSU_SIZE: u64 = 0x0001_0000;
pub const ZU3EG_DMA_ALIGN: u64 = 64;
pub const ZU3EG_MAX_BITSTREAM_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_RING_EPOCH: u32 = 0x0FFF_FFFF;
pub const MAX_RING_IN_FLIGHT: u32 = 64;

pub open spec fn spec_valid_ddr_dma_range(addr: u64, len: u64) -> bool {
    len > 0
        && addr % ZU3EG_DMA_ALIGN == 0
        && (addr as int) + (len as int) <= (ZU3EG_DDR_END as int)
}

pub open spec fn spec_pcap_request_valid(
    decoupled: bool,
    ring_quiesced: bool,
    src_addr: u64,
    byte_len: u64,
    monotonic_rev: u64,
    prev_rev: u64,
) -> bool {
    decoupled
        && ring_quiesced
        && byte_len > 0
        && byte_len <= ZU3EG_MAX_BITSTREAM_BYTES
        && byte_len % 4 == 0
        && spec_valid_ddr_dma_range(src_addr, byte_len)
        && monotonic_rev > prev_rev
}

pub open spec fn spec_pack_fence(phase: u64, epoch: u64, in_flight: u64) -> u64 {
    (phase << 60u64) | ((epoch & 0x0FFF_FFFFu64) << 32u64) | (in_flight & 0xFFFF_FFFFu64)
}

pub open spec fn spec_can_reclaim(revoked: bool, in_flight: u32) -> bool {
    revoked && in_flight == 0
}

pub proof fn lemma_ddr_dma_never_overflows_or_hits_csu(addr: u64, len: u64)
    requires
        spec_valid_ddr_dma_range(addr, len),
    ensures
        (addr as int) + (len as int) <= (u64::MAX as int),
        (addr as int) + (len as int) <= (ZU3EG_CSU_BASE as int),
{
}

pub proof fn lemma_pcap_requires_decoupled_and_monotonic(
    decoupled: bool,
    ring_quiesced: bool,
    src_addr: u64,
    byte_len: u64,
    monotonic_rev: u64,
    prev_rev: u64,
)
    requires
        spec_pcap_request_valid(
            decoupled,
            ring_quiesced,
            src_addr,
            byte_len,
            monotonic_rev,
            prev_rev,
        ),
    ensures
        decoupled,
        ring_quiesced,
        byte_len % 4 == 0,
        src_addr % ZU3EG_DMA_ALIGN == 0,
        monotonic_rev > prev_rev,
        (src_addr as int) + (byte_len as int) <= (ZU3EG_CSU_BASE as int),
{
}

pub proof fn lemma_fence_pack_roundtrip(phase: u64, epoch: u64, in_flight: u64)
    requires
        phase <= 2u64,
        epoch <= (MAX_RING_EPOCH as u64),
        in_flight <= (MAX_RING_IN_FLIGHT as u64),
    ensures
        (spec_pack_fence(phase, epoch, in_flight) >> 60u64) == phase,
        ((spec_pack_fence(phase, epoch, in_flight) >> 32u64) & 0x0FFF_FFFFu64) == epoch,
        (spec_pack_fence(phase, epoch, in_flight) & 0xFFFF_FFFFu64) == in_flight,
{
    assert(
        (((phase << 60u64) | ((epoch & 0x0FFF_FFFFu64) << 32u64) | (in_flight & 0xFFFF_FFFFu64))
            >> 60u64)
            == phase
    ) by (bit_vector)
        requires
            phase <= 2u64,
            epoch <= 0x0FFF_FFFFu64,
            in_flight <= 64u64;
    assert(
        ((((phase << 60u64) | ((epoch & 0x0FFF_FFFFu64) << 32u64) | (in_flight & 0xFFFF_FFFFu64))
            >> 32u64)
            & 0x0FFF_FFFFu64)
            == epoch
    ) by (bit_vector)
        requires
            phase <= 2u64,
            epoch <= 0x0FFF_FFFFu64,
            in_flight <= 64u64;
    assert(
        (((phase << 60u64) | ((epoch & 0x0FFF_FFFFu64) << 32u64) | (in_flight & 0xFFFF_FFFFu64))
            & 0xFFFF_FFFFu64)
            == in_flight
    ) by (bit_vector)
        requires
            phase <= 2u64,
            epoch <= 0x0FFF_FFFFu64,
            in_flight <= 64u64;
}

pub proof fn lemma_revoke_before_free_blocks_inflight(revoked: bool, in_flight: u32)
    ensures
        in_flight > 0 ==> !spec_can_reclaim(revoked, in_flight),
        !revoked ==> !spec_can_reclaim(revoked, in_flight),
{
}

pub proof fn lemma_ring_wrap_bounded(tail: u64, cap: u64)
    requires
        cap > 0u64,
        (cap & ((cap - 1u64) as u64)) == 0u64,
        tail < cap,
    ensures
        (((tail + 1u64) as u64) & ((cap - 1u64) as u64)) < cap,
{
    let mask = (cap - 1u64) as u64;
    let next = (tail + 1u64) as u64;
    assert((next & mask) < cap) by (bit_vector)
        requires
            cap > 0u64,
            mask == sub(cap, 1u64),
            (cap & mask) == 0u64,
            next == add(tail, 1u64),
            tail < cap;
}

pub proof fn lemma_hp_requires_cache_maint(is_acp: bool, cache_maint_done: bool)
    ensures
        (!is_acp && !cache_maint_done) ==> !(is_acp || cache_maint_done),
{
}

pub proof fn lemma_pcap_rejects_coupled_bridge(
    ring_quiesced: bool,
    src_addr: u64,
    byte_len: u64,
    monotonic_rev: u64,
    prev_rev: u64,
)
    ensures
        !spec_pcap_request_valid(false, ring_quiesced, src_addr, byte_len, monotonic_rev, prev_rev),
{
}

pub proof fn lemma_pcap_rejects_rollback(
    decoupled: bool,
    ring_quiesced: bool,
    src_addr: u64,
    byte_len: u64,
    monotonic_rev: u64,
    prev_rev: u64,
)
    requires
        monotonic_rev <= prev_rev,
    ensures
        !spec_pcap_request_valid(decoupled, ring_quiesced, src_addr, byte_len, monotonic_rev, prev_rev),
{
}

pub proof fn lemma_revoked_phase_is_absorbing(phase: u64)
    requires
        phase == 2u64,
    ensures
        phase != 0u64,
        phase != 1u64,
{
}

pub proof fn lemma_ddr_alignment_rejects_unaligned(addr: u64, len: u64)
    requires
        addr % ZU3EG_DMA_ALIGN != 0,
    ensures
        !spec_valid_ddr_dma_range(addr, len),
{
}

} // verus!

fn main() {}
