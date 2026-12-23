//! Zero-assumption Kani proofs for `elysian-cyrene-av-stack` (`DAB-228`).

use crate::cyrene_av::hda::{CorbRirbState, HdaError, HdaVerb};
use crate::cyrene_av::uac2::{Uac2ClockDomain, Uac2DeviceProfile};
use crate::cyrene_av::uvc::{UvcFrameAccumulator, UvcPacket};
use crate::cyrene_av::v4l2loopback::{LoopbackFrameQueue, SLOT_FREE, SLOT_READY, SLOT_WRITING};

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
