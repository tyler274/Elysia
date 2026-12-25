//! Zero-assumption Kani proofs for `elysian-cyrene-av-stack` (`DAB-228`).

use crate::cyrene_av::hda::{
    CorbRirbState, HDA_MMIO_POISON_U32, HdaError, HdaResponse, HdaVerb, validate_hda_dma_ring_base,
    validate_hda_response, validate_ring_ptr,
};
use crate::cyrene_av::uac2::{
    UAC2_MAX_CLOCK_SELECTOR_PINS, UAC2_MAX_ISOCH_PACKET_BYTES, Uac2ClockDomain, Uac2DeviceProfile,
    validate_clock_selector,
};
use crate::cyrene_av::uvc::{
    UVC_MAX_FRAME_BYTES, UVC_MIN_FRAME_INTERVAL_100NS, UVC_PROBE_MIN_LEN, UvcFrameAccumulator,
    UvcPacket, checked_uvc_frame_bytes, parse_and_validate_probe,
};
use crate::cyrene_av::v4l2loopback::{
    LoopbackFrameQueue, OwnedLoopbackQueue, SLOT_FREE, SLOT_READY, SLOT_WRITING,
};

#[kani::proof]
fn proof_uac2_clock_domain_respects_device_limits() {
    let is_scarlett: bool = kani::any();
    let profile = if is_scarlett {
        Uac2DeviceProfile::Scarlett4i4Gen4
    } else {
        Uac2DeviceProfile::RealtekAlc408x
    };
    let cfg = Uac2ClockDomain {
        profile,
        sample_rate_hz: kani::any(),
        bit_depth: kani::any(),
        channels: kani::any(),
    };
    if cfg.validate().is_ok() {
        assert!(cfg.sample_rate_hz <= profile.max_sample_rate_hz());
        assert!(matches!(cfg.bit_depth, 16 | 24 | 32));
        assert!(cfg.channels >= 1 && cfg.channels <= profile.max_channels());
        assert!(cfg.frame_bytes() >= 2 && cfg.frame_bytes() <= 32);
    }
}

#[kani::proof]
fn proof_hda_verb_roundtrip_and_corb_bounds() {
    let codec_addr: u8 = kani::any();
    let node_id: u8 = kani::any();
    let payload: u32 = kani::any();
    let v = HdaVerb {
        codec_addr,
        node_id,
        payload,
    };
    match v.encode() {
        Some(raw) => {
            let d = HdaVerb::decode(raw);
            assert_eq!(d, v);
            let mut ring = CorbRirbState::<2>::new();
            assert_eq!(ring.submit_verb(v), Ok(1));
            assert_eq!(ring.submit_verb(v), Err(HdaError::CorbFull));
            assert_eq!(ring.hw_complete_one(0x55), Some(raw));
            assert_eq!(ring.poll_response().unwrap().codec_addr(), codec_addr);
        }
        None => {
            assert!(codec_addr > 0x0f || node_id > 0x7f || payload > 0x000f_ffff);
        }
    }
}

#[kani::proof]
fn proof_uvc_accumulator_never_exceeds_dma_cap() {
    let max_bytes: usize = kani::any();
    let mut acc = UvcFrameAccumulator::new(max_bytes);
    let len0: u8 = kani::any();
    let slice = [0u8; 4];
    let used = (len0 as usize) % 5;
    let pkt = UvcPacket {
        header_len: 2,
        fid: kani::any(),
        eof: kani::any(),
        payload: &slice[..used],
    };
    if acc.ingest(pkt).is_ok() {
        assert!(acc.bytes_written() <= max_bytes);
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn proof_loopback_slot_linear_ownership() {
    let q = LoopbackFrameQueue::<1>::new();
    assert_eq!(q.state(0), Some(SLOT_FREE));
    assert!(!q.release_read(0));
    assert_eq!(q.acquire_write(), Some(0));
    assert_eq!(q.state(0), Some(SLOT_WRITING));
    assert_eq!(q.acquire_write(), None);
    assert!(q.commit_write(0));
    assert_eq!(q.state(0), Some(SLOT_READY));
    assert_eq!(q.acquire_read(), Some(0));
    assert!(q.release_read(0));
    assert!(!q.release_read(0));
    assert_eq!(q.state(0), Some(SLOT_FREE));
}

#[kani::proof]
fn proof_uac2_clock_selector_and_isoch_bounds() {
    let num_pins: u8 = kani::any();
    let sel_pin: u8 = kani::any();
    if let Ok(pin) = validate_clock_selector(num_pins, sel_pin) {
        assert!(num_pins >= 1 && num_pins <= UAC2_MAX_CLOCK_SELECTOR_PINS);
        assert!(pin >= 1 && pin <= num_pins);
    }
    let cfg = Uac2ClockDomain {
        profile: if kani::any() {
            Uac2DeviceProfile::Scarlett4i4Gen4
        } else {
            Uac2DeviceProfile::RealtekAlc408x
        },
        sample_rate_hz: kani::any(),
        bit_depth: kani::any(),
        channels: kani::any(),
    };
    let frames: usize = kani::any();
    if let Ok(total) = cfg.checked_isoch_packet_bytes(frames) {
        assert!(total >= 1 && total <= UAC2_MAX_ISOCH_PACKET_BYTES);
    }
}

#[kani::proof]
fn proof_hda_dma_base_ptr_and_poison_rejected() {
    let addr: u64 = kani::any();
    let entries: usize = kani::any();
    let entry_bytes: usize = kani::any();
    if let Ok(ok_addr) = validate_hda_dma_ring_base(addr, entries, entry_bytes) {
        assert!(ok_addr != 0 && ok_addr != u64::MAX);
        assert!(ok_addr != HDA_MMIO_POISON_U32 as u64);
        assert!(ok_addr % 128 == 0);
    }
    let raw_ptr: u32 = kani::any();
    if let Ok(idx) = validate_ring_ptr(raw_ptr, entries) {
        assert!(raw_ptr != HDA_MMIO_POISON_U32);
        assert!(idx < entries);
    }
    let resp = HdaResponse {
        data: kani::any(),
        resp_ex: kani::any(),
    };
    if validate_hda_response(resp).is_err() {
        assert!(resp.data == HDA_MMIO_POISON_U32 && resp.resp_ex == HDA_MMIO_POISON_U32);
    }
}

#[kani::proof]
fn proof_uvc_probe_and_frame_bytes_bounded() {
    let buf: [u8; UVC_PROBE_MIN_LEN] = kani::any();
    if let Ok(probe) = parse_and_validate_probe(&buf) {
        assert!(probe.format_index > 0 && probe.frame_index > 0);
        assert!(probe.frame_interval_100ns >= UVC_MIN_FRAME_INTERVAL_100NS);
        assert!(probe.frame_interval_100ns != u32::MAX);
        assert!(
            probe.max_video_frame_size > 0 && probe.max_video_frame_size <= UVC_MAX_FRAME_BYTES
        );
        assert!(probe.max_payload_transfer_size <= probe.max_video_frame_size);
    }
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let bpp: u32 = kani::any();
    if let Ok(total) = checked_uvc_frame_bytes(w, h, bpp) {
        assert!(total <= UVC_MAX_FRAME_BYTES);
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn proof_owned_loopback_rejects_stale_token() {
    let q = OwnedLoopbackQueue::<1>::new();
    let t1 = q.acquire_write().unwrap();
    assert_eq!(t1.generation, 1);
    assert!(q.commit_write(t1));
    let r1 = q.acquire_read().unwrap();
    assert!(q.release_read(r1));
    let t2 = q.acquire_write().unwrap();
    assert_eq!(t2.generation, 2);
    assert!(!q.commit_write(t1));
    assert!(!q.release_read(r1));
    assert!(q.commit_write(t2));
    let r2 = q.acquire_read().unwrap();
    assert!(!q.release_read(r1));
    assert!(q.release_read(r2));
    assert_eq!(q.state_and_gen(0), Some((SLOT_FREE, 2)));
}
