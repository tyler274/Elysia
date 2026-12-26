//! Bounded Kani verification harnesses for `elysia-fpga-accel` (zero `kani::assume`).

use crate::{
    common::{
        AccelBackend, AccelHealth, AccelKind, DMA_ALIGN_BYTES, MAX_OFFLOAD_BYTES,
        resolve_dispatch_backend, validate_dma_span,
    },
    net_fw::{FwRuleDesc, MAX_VLAN_ID, NetAction, NetProto},
    video::{
        VIDEO_MAX_DIM, VIDEO_MIN_DIM, VideoCodecKind, VideoDirection, VideoFrameDesc,
        VideoPixelFormat,
    },
    vision_isp::ISP_STAGE_VALID_MASK,
    zfs_crypto::{AES_GCM_TAG_BYTES, BLAKE3_DIGEST_BYTES, CryptoOp, MAX_KEY_SLOTS, ZfsCryptoDesc},
};

#[kani::proof]
fn proof_fallback_never_selects_fpga_when_unhealthy() {
    let h_raw: u8 = kani::any();
    let k_raw: u8 = kani::any();
    let gpu: bool = kani::any();

    let health = match h_raw % 5 {
        0 => AccelHealth::Healthy,
        1 => AccelHealth::Degraded,
        2 => AccelHealth::Poisoned,
        3 => AccelHealth::Absent,
        _ => AccelHealth::Faulted,
    };
    let kind = match k_raw % 5 {
        0 => AccelKind::VideoCodec,
        1 => AccelKind::VisionIsp,
        2 => AccelKind::AudioDsp,
        3 => AccelKind::NetFirewall,
        _ => AccelKind::ZfsCrypto,
    };

    let backend = resolve_dispatch_backend(health, kind, gpu);
    if !matches!(health, AccelHealth::Healthy) {
        assert!(!matches!(backend, AccelBackend::Fpga));
    } else {
        assert!(matches!(backend, AccelBackend::Fpga));
    }
    if !gpu {
        assert!(!matches!(backend, AccelBackend::GpuFallback));
    }
}

#[kani::proof]
fn proof_validate_dma_span_sound() {
    let addr: u64 = kani::any();
    let len: u32 = kani::any();
    if validate_dma_span(addr, len, MAX_OFFLOAD_BYTES).is_ok() {
        assert!(addr != 0);
        assert!(len != 0);
        assert!(len <= MAX_OFFLOAD_BYTES);
        assert!(addr != u64::MAX);
        assert!(len != u32::MAX);
        assert!(addr % (DMA_ALIGN_BYTES as u64) == 0);
        assert!(addr.checked_add(len as u64).is_some());
    }
}

#[kani::proof]
fn proof_video_desc_validate_bounds() {
    let w: u16 = kani::any();
    let h: u16 = kani::any();
    let fmt_idx: u8 = kani::any();
    let format = match fmt_idx % 3 {
        0 => VideoPixelFormat::Nv12,
        1 => VideoPixelFormat::P010,
        _ => VideoPixelFormat::Yuv444p10,
    };
    let desc = VideoFrameDesc {
        codec: VideoCodecKind::Av1,
        direction: VideoDirection::Decode,
        format,
        width: w,
        height: h,
        bitstream_addr: kani::any(),
        bitstream_len: kani::any(),
        surface_addr: kani::any(),
        surface_len: kani::any(),
        pts: 0,
        seq_id: 1,
    };
    if desc.validate().is_ok() {
        assert!(w >= VIDEO_MIN_DIM && w <= VIDEO_MAX_DIM && w % 2 == 0);
        assert!(h >= VIDEO_MIN_DIM && h <= VIDEO_MAX_DIM && h % 2 == 0);
        assert!(desc.surface_len <= MAX_OFFLOAD_BYTES);
    }
}

#[kani::proof]
fn proof_fw_rule_validate_bounds() {
    let rule = FwRuleDesc {
        rule_id: kani::any(),
        priority: kani::any(),
        vlan_id: kani::any(),
        src_ipv4: kani::any(),
        src_prefix: kani::any(),
        dst_ipv4: kani::any(),
        dst_prefix: kani::any(),
        src_port_min: kani::any(),
        src_port_max: kani::any(),
        dst_port_min: kani::any(),
        dst_port_max: kani::any(),
        proto: NetProto::Tcp,
        action: NetAction::Pass,
    };
    if rule.validate().is_ok() {
        assert!(rule.src_prefix <= 32);
        assert!(rule.dst_prefix <= 32);
        assert!(rule.src_port_min <= rule.src_port_max);
        assert!(rule.dst_port_min <= rule.dst_port_max);
        assert!(rule.vlan_id <= MAX_VLAN_ID);
    }
}

#[kani::proof]
fn proof_zfs_crypto_key_slot_and_tag_bounds() {
    let op_idx: u8 = kani::any();
    let op = match op_idx % 5 {
        0 => CryptoOp::Blake3Hash,
        1 => CryptoOp::Aes256GcmEncrypt,
        2 => CryptoOp::Aes256GcmDecrypt,
        3 => CryptoOp::Lz4Compress,
        _ => CryptoOp::Lz4Decompress,
    };
    let desc = ZfsCryptoDesc {
        op,
        key_slot: kani::any(),
        src_addr: kani::any(),
        src_len: kani::any(),
        dst_addr: kani::any(),
        dst_len: kani::any(),
        iv_counter: 0,
        seq_id: 1,
    };
    if desc.validate().is_ok() {
        match op {
            CryptoOp::Blake3Hash => {
                assert!(desc.key_slot == 0);
                assert!(desc.dst_len >= BLAKE3_DIGEST_BYTES);
            }
            CryptoOp::Aes256GcmEncrypt => {
                assert!(desc.key_slot < MAX_KEY_SLOTS);
                assert!(desc.dst_len >= desc.src_len + AES_GCM_TAG_BYTES);
            }
            CryptoOp::Aes256GcmDecrypt => {
                assert!(desc.key_slot < MAX_KEY_SLOTS);
                assert!(desc.src_len >= AES_GCM_TAG_BYTES);
                assert!(desc.dst_len >= desc.src_len - AES_GCM_TAG_BYTES);
            }
            CryptoOp::Lz4Compress | CryptoOp::Lz4Decompress => {
                assert!(desc.key_slot == 0);
            }
        }
    }
}

#[kani::proof]
fn proof_isp_stage_mask_exact() {
    let stages: u32 = kani::any();
    let valid = stages != 0 && (stages & !ISP_STAGE_VALID_MASK) == 0;
    if valid {
        assert!(stages <= 0x7F);
        assert!(stages >= 1);
    }
}
