//! Host and Miri unit tests covering all 5 FPGA accelerator pipelines,
//! wire round-trips, poison rejection, and fail-closed CPU/GPU fallback.

use elysia_fpga_accel::*;

#[test]
fn video_av1_hevc_roundtrip_and_guards() {
    let desc = VideoFrameDesc {
        codec: VideoCodecKind::Av1,
        direction: VideoDirection::Decode,
        format: VideoPixelFormat::Nv12,
        width: 1920,
        height: 1080,
        bitstream_addr: 0x1000,
        bitstream_len: 65_536,
        surface_addr: 0x20000,
        surface_len: 1920 * 1080 * 3 / 2,
        pts: 42_000,
        seq_id: 7,
    };
    let wire = desc.encode_le().unwrap();
    let decoded = VideoFrameDesc::decode_le(&wire).unwrap();
    assert_eq!(decoded, desc);

    // Reject odd dimension and reserved tail byte tampering.
    let mut bad = desc;
    bad.width = 1921;
    assert_eq!(bad.validate(), Err(AccelError::InvalidRegion));
    let mut tampered = wire;
    tampered[63] = 1;
    assert_eq!(
        VideoFrameDesc::decode_le(&tampered),
        Err(AccelError::InvalidDescriptor)
    );
}

#[test]
fn vision_isp_roundtrip_and_unknown_stage_rejected() {
    let desc = IspFrameDesc {
        bayer: BayerPattern::Rggb,
        stages: ISP_STAGE_BLACK_LEVEL | ISP_STAGE_DEMOSAIC | ISP_STAGE_TENSOR_NORM,
        width: 640,
        height: 480,
        raw_addr: 0x4000,
        raw_len: 640 * 480,
        out_addr: 0x10_0000,
        out_len: 640 * 480 * 3,
        seq_id: 9,
    };
    let wire = desc.encode_le().unwrap();
    assert_eq!(IspFrameDesc::decode_le(&wire).unwrap(), desc);

    let mut bad = desc;
    bad.stages |= 1 << 31;
    assert_eq!(bad.validate(), Err(AccelError::UnsupportedFormat));
}

#[test]
fn audio_dsp_roundtrip_and_bounds() {
    let desc = AudioDspDesc {
        op: AudioDspOp::MelSpectrogram,
        channels: 2,
        sample_rate: AudioSampleRate::Hz48000,
        frames: 1024,
        in_addr: 0x8000,
        in_len: 1024 * 2 * 4,
        out_addr: 0x1_0000,
        out_len: 16_384,
        seq_id: 3,
    };
    let wire = desc.encode_le().unwrap();
    assert_eq!(AudioDspDesc::decode_le(&wire).unwrap(), desc);

    let mut bad = desc;
    bad.channels = 9;
    assert_eq!(bad.validate(), Err(AccelError::InvalidRegion));
}

#[test]
fn net_fw_roundtrip_and_sw_fallback_classifier() {
    let allow_https = FwRuleDesc {
        rule_id: 10,
        priority: 100,
        vlan_id: 0,
        src_ipv4: 0x0A00_0000,
        src_prefix: 8,
        dst_ipv4: 0xC0A8_0101,
        dst_prefix: 32,
        src_port_min: 1024,
        src_port_max: 65535,
        dst_port_min: 443,
        dst_port_max: 443,
        proto: NetProto::Tcp,
        action: NetAction::Pass,
    };
    let wire = allow_https.encode_le().unwrap();
    assert_eq!(FwRuleDesc::decode_le(&wire).unwrap(), allow_https);

    let hit = FwPacketTuple {
        vlan_id: 0,
        src_ipv4: 0x0A01_0203,
        dst_ipv4: 0xC0A8_0101,
        src_port: 50000,
        dst_port: 443,
        proto: 6,
    };
    assert_eq!(classify_packet_sw(&[allow_https], &hit), NetAction::Pass);

    let miss = FwPacketTuple {
        dst_port: 22,
        ..hit
    };
    assert_eq!(classify_packet_sw(&[allow_https], &miss), NetAction::Drop);
}

#[test]
fn zfs_crypto_handle_only_and_tag_capacity() {
    let enc = ZfsCryptoDesc {
        op: CryptoOp::Aes256GcmEncrypt,
        key_slot: 5,
        src_addr: 0x4000,
        src_len: 4096,
        dst_addr: 0x8000,
        dst_len: 4096 + AES_GCM_TAG_BYTES,
        iv_counter: 1234,
        seq_id: 11,
    };
    let wire = enc.encode_le().unwrap();
    assert_eq!(ZfsCryptoDesc::decode_le(&wire).unwrap(), enc);

    let mut bad_slot = enc;
    bad_slot.key_slot = MAX_KEY_SLOTS;
    assert_eq!(bad_slot.validate(), Err(AccelError::UnsupportedCipher));

    let mut short_dst = enc;
    short_dst.dst_len = 4096;
    assert_eq!(short_dst.validate(), Err(AccelError::LengthExceeded));
}

#[test]
fn runtime_poison_latches_and_falls_back_gracefully() {
    let desc = ZfsCryptoDesc {
        op: CryptoOp::Blake3Hash,
        key_slot: 0,
        src_addr: 0x4000,
        src_len: 4096,
        dst_addr: 0x8000,
        dst_len: BLAKE3_DIGEST_BYTES,
        iv_counter: 0,
        seq_id: 1,
    };
    let wire = desc.encode_le().unwrap();

    let mut rt = FpgaAccelRuntime::new(AccelKind::ZfsCrypto, AccelHealth::Healthy, true);
    let d1 = rt.submit(1, wire).unwrap();
    let d2 = rt.submit(2, wire).unwrap();
    assert_eq!(d1.backend, AccelBackend::Fpga);
    assert!(!d1.used_fallback);
    assert_eq!(d2.backend, AccelBackend::Fpga);

    // Link poison drains pending work into CPU fallback and latches Poisoned.
    assert_eq!(
        rt.complete(CompletionEvent {
            seq_id: 1,
            status: POISON_U32,
        }),
        Err(AccelError::DevicePoisoned)
    );
    assert_eq!(rt.health(), AccelHealth::Poisoned);
    assert_eq!(rt.pending_fpga(), 0);

    let d3 = rt.submit(3, wire).unwrap();
    assert_eq!(d3.backend, AccelBackend::CpuFallback);
    assert!(d3.used_fallback);
    assert_eq!(rt.stats(), (2, 0, 3, 1));

    // Video codec falls back to GPU when available.
    let mut vid = FpgaAccelRuntime::new(AccelKind::VideoCodec, AccelHealth::Absent, true);
    let v1 = vid.submit(1, wire).unwrap();
    assert_eq!(v1.backend, AccelBackend::GpuFallback);
    assert!(v1.used_fallback);
}
