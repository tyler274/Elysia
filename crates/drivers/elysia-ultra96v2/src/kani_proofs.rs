//! Zero-`kani::assume` Kani harnesses for `elysia-ultra96v2`.

use crate::axi_dma::{
    AxiCacheAttr, AxiDmaDesc, MAX_RING_EPOCH, RingPhase, pack_fence, unpack_fence,
    validate_axi_dma_desc_scalars,
};
use crate::board::{ZU3EG_CSU_BASE, ZU3EG_CSU_SIZE, ZU3EG_DDR_END, is_valid_ddr_dma_range};
use crate::pcap::{DecouplerState, ZU3EG_MAX_BITSTREAM_BYTES, validate_pcap_request_scalars};

#[kani::proof]
fn kani_ddr_dma_range_no_overflow_and_excludes_mmio() {
    let addr: u64 = kani::any();
    let len: u64 = kani::any();
    if is_valid_ddr_dma_range(addr, len) {
        assert!(len > 0);
        assert!(addr % 64 == 0);
        let end = addr.checked_add(len).expect("no overflow");
        assert!(end <= ZU3EG_DDR_END);
        assert!(end <= ZU3EG_CSU_BASE || addr >= ZU3EG_CSU_BASE + ZU3EG_CSU_SIZE);
    }
}

#[kani::proof]
fn kani_pcap_request_enforces_decoupler_and_alignment() {
    let decoupled: bool = kani::any();
    let is_partial: bool = kani::any();
    let src_addr: u64 = kani::any();
    let byte_len: u64 = kani::any();
    let monotonic_rev: u64 = kani::any();
    let prev_rev: u64 = kani::any();
    let ring_quiesced: bool = kani::any();

    let decoupler = if decoupled {
        DecouplerState::Decoupled
    } else {
        DecouplerState::Coupled
    };
    if validate_pcap_request_scalars(
        decoupler,
        is_partial,
        src_addr,
        byte_len,
        monotonic_rev,
        prev_rev,
        ring_quiesced,
    )
    .is_ok()
    {
        assert!(decoupled);
        assert!(ring_quiesced);
        assert!(byte_len > 0 && byte_len <= ZU3EG_MAX_BITSTREAM_BYTES);
        assert!(byte_len % 4 == 0);
        assert!(src_addr % 64 == 0);
        assert!(monotonic_rev > prev_rev);
    }
}

#[kani::proof]
fn kani_axi_dma_desc_roundtrip_and_bounds() {
    let next_desc: u64 = kani::any();
    let buf_addr: u64 = kani::any();
    let buf_len: u32 = kani::any();
    let control: u32 = kani::any();
    let status: u32 = kani::any();
    let epoch: u32 = kani::any();
    let coherent: bool = kani::any();
    let maint_done: bool = kani::any();
    let cache_attr = if coherent {
        AxiCacheAttr::AcpCoherent
    } else {
        AxiCacheAttr::HpNonCoherent {
            cache_maint_done: maint_done,
        }
    };

    if validate_axi_dma_desc_scalars(next_desc, buf_addr, buf_len, cache_attr).is_ok() {
        assert!(coherent || maint_done);
        let desc = AxiDmaDesc {
            next_desc,
            buf_addr,
            buf_len,
            control,
            status,
            cache_attr,
            epoch,
        };
        let encoded = desc.encode_le();
        let decoded = AxiDmaDesc::decode_le(&encoded);
        assert_eq!(decoded, desc);
    }
}

#[kani::proof]
fn kani_ring_fence_pack_roundtrip_and_bounds() {
    let phase = match kani::any::<u8>() % 3 {
        0 => RingPhase::Active,
        1 => RingPhase::Draining,
        _ => RingPhase::Revoked,
    };
    let epoch: u32 = kani::any();
    let in_flight: u32 = kani::any();
    if epoch <= MAX_RING_EPOCH {
        let word = pack_fence(phase, epoch, in_flight);
        let (p2, e2, i2) = unpack_fence(word);
        assert_eq!(p2, phase);
        assert_eq!(e2, epoch);
        assert_eq!(i2, in_flight);
    }
}
