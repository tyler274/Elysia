//! Zero-`kani::assume` Kani verification harnesses for Elysia `drm-amd`.

use crate::{
    AMDGPU_HW_IP_GFX, AmdError, AmdGpuDevice, AmdGpuIpProfile, AmdIhRing, DcnScanoutState,
    VcnCodecStub,
};

#[kani::proof]
fn amd_ih_ring_wraparound_bounded() {
    let mut ring = AmdIhRing::new(8).unwrap();
    let push_n: u32 = kani::any();
    let pop_n: u32 = kani::any();
    ring.push_iv(push_n);
    assert!(ring.pending() < 8);
    let took = ring.pop_ivs(pop_n);
    assert!(took <= 7);
    assert!(ring.pending() < 8);
}

#[kani::proof]
fn amd_dcn_scanout_rejects_overflow_and_small_pitch() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let p: u32 = kani::any();
    let bytes: u64 = kani::any();
    let mut dcn = DcnScanoutState::disabled();
    if dcn.set_plane(w, h, p, 1, bytes).is_ok() {
        assert!(w > 0 && w <= 7680);
        assert!(h > 0 && h <= 4320);
        assert!(p >= w);
        assert!((p as u64) * (h as u64) <= bytes);
    }
}

#[kani::proof]
fn amd_vcn_dormant_always_fails_closed() {
    let ip: u32 = kani::any();
    let stub = VcnCodecStub::dormant();
    assert_eq!(
        stub.open_session(AmdGpuIpProfile::cyrene_radeon_610m(), ip),
        Err(AmdError::UnsupportedIp)
    );
}

#[kani::proof]
fn amd_cs_rejects_zero_ib_dwords() {
    let mut dev: AmdGpuDevice<2, 2, 2> =
        AmdGpuDevice::new(AmdGpuIpProfile::cyrene_radeon_610m()).unwrap();
    assert_eq!(
        dev.submit_cs(AMDGPU_HW_IP_GFX, 1, 0, 0, 10),
        Err(AmdError::InvalidCsChunk)
    );
}

#[kani::proof]
fn amd_alloc_and_map_rolls_back_on_bad_va() {
    let mut dev: AmdGpuDevice<2, 2, 2> =
        AmdGpuDevice::new(AmdGpuIpProfile::cyrene_radeon_610m()).unwrap();
    let res = dev.alloc_and_map_bo(4096, 0x1000); // below va_min (0x1_0000)
    assert!(res.is_err());
    assert!(dev.gem.is_empty());
    assert!(dev.vm.is_empty());
}

#[kani::proof]
fn amd_pm4_header_roundtrip_and_type3_only() {
    use crate::rings::{Gfx103Pm4Header, PM4_MAX_COUNT_DW};

    let opcode: u8 = kani::any();
    let count_dw: u32 = kani::any();
    let predicated: bool = kani::any();
    let compute: bool = kani::any();
    let hdr = Gfx103Pm4Header {
        opcode,
        count_dw,
        predicated,
        compute,
    };
    if count_dw == 0 || count_dw > PM4_MAX_COUNT_DW {
        assert!(hdr.encode().is_err());
    } else {
        let raw = hdr.encode().unwrap();
        let dec = Gfx103Pm4Header::decode(raw).unwrap();
        assert!(dec == hdr);
    }
    let bad_raw: u32 = kani::any();
    if (bad_raw >> 30) != 3 {
        assert!(Gfx103Pm4Header::decode(bad_raw).is_err());
    }
}

#[kani::proof]
fn amd_ring_buffer_wraparound_conservation() {
    use crate::rings::AmdRingBuffer;

    let mut ring: AmdRingBuffer<8> = AmdRingBuffer::new().unwrap();
    let p1: usize = kani::any();
    let r1: usize = kani::any();
    let p2: usize = kani::any();
    let _ = ring.push_dwords(p1);
    assert!(ring.conservation_holds());
    let _ = ring.retire_dwords(r1);
    assert!(ring.conservation_holds());
    let _ = ring.push_dwords(p2);
    assert!(ring.conservation_holds());
    assert!(ring.pending() <= ring.max_pending());
}

#[kani::proof]
fn amd_sdma52_and_dcn315_bounds_sound() {
    use crate::rings::{Dcn315PlaneConfig, DcnPixelFormat, SDMA_MAX_COPY_BYTES, Sdma52CopyPacket};

    let src: u64 = kani::any();
    let dst: u64 = kani::any();
    let bytes: u32 = kani::any();
    if let Ok(pkt) = Sdma52CopyPacket::new(src, dst, bytes) {
        assert!(pkt.bytes > 0 && pkt.bytes <= SDMA_MAX_COPY_BYTES);
        assert!(pkt.src_va.checked_add(pkt.bytes as u64).is_some());
        assert!(pkt.dst_va.checked_add(pkt.bytes as u64).is_some());
    }

    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let pitch: u32 = kani::any();
    let fb: u64 = kani::any();
    let fmt = if kani::any() {
        DcnPixelFormat::Nv12
    } else {
        DcnPixelFormat::Xrgb8888
    };
    let cfg = Dcn315PlaneConfig {
        src_w: w,
        src_h: h,
        pitch_bytes: pitch,
        format: fmt,
        fb_bytes: fb,
    };
    if let Ok(total) = cfg.validate() {
        assert!(w > 0 && w <= 7680 && h > 0 && h <= 4320);
        assert!(total <= fb);
        if matches!(fmt, DcnPixelFormat::Nv12) {
            assert!((w & 1) == 0 && (h & 1) == 0);
        }
    }
}
