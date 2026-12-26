//! Zero-`kani::assume` formal verification proofs for the RTL8126 pure-safe
//! BAR MMIO bounds checker, TX/RX descriptor rings, MSI-X IRQ-to-waker bridge,
//! and PHY firmware load/verify state machine.

use crate::mmio::{BarAperture, BarError, MmioBus};
use crate::msix_bridge::MsixIrqBridge;
use crate::phy_fw::{PhyFirmwareLoader, PhyFwPhase};
use crate::{
    DEFAULT_MTU, FW_FORMAT_VERSION, FW_HEADER_LEN, FW_MAGIC, MsixVector, RssHashType, Rtl8126Error,
    RxOffloadResult, RxRing, TxOffload, TxRing,
};

/// Minimal zero-array `MmioBus` whose `CR_RST` and `PHYAR` handshakes complete
/// on the first poll, keeping CBMC verification focused on the loader FSM.
struct InstantMmioBus;

impl MmioBus for InstantMmioBus {
    fn bar_len(&self) -> usize {
        crate::mmio::RTL8126_BAR_SIZE
    }

    fn read_u8(&self, _offset: usize) -> Result<u8, BarError> {
        Ok(0)
    }

    fn read_u16(&self, _offset: usize) -> Result<u16, BarError> {
        Ok(0)
    }

    fn read_u32(&self, _offset: usize) -> Result<u32, BarError> {
        Ok(0)
    }

    fn write_u8(&mut self, _offset: usize, _val: u8) -> Result<(), BarError> {
        Ok(())
    }

    fn write_u16(&mut self, _offset: usize, _val: u16) -> Result<(), BarError> {
        Ok(())
    }

    fn write_u32(&mut self, _offset: usize, _val: u32) -> Result<(), BarError> {
        Ok(())
    }
}

#[kani::proof]
fn kani_bar_aperture_bounds_and_alignment() {
    let ap = BarAperture::new(0xFEB0_0000, 0x1000);
    let offset: usize = kani::any();
    let width_sel: u8 = kani::any();
    let width = match width_sel & 3 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };

    let res = ap.check_access(offset, width);
    if width == 8 {
        assert!(res.is_err());
    } else if (offset & (width - 1)) != 0 {
        assert!(res.is_err());
    } else if offset.checked_add(width).is_none_or(|end| end > 0x1000) {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
    }
    // Non-vacuous witnesses: valid 32-bit TNPDS_LO, out-of-bounds, and misaligned.
    assert!(ap.check_access(crate::regs::TNPDS_LO, 4).is_ok());
    assert!(ap.check_access(0x0FFE, 4).is_err());
    assert!(ap.check_access(0x0002, 4).is_err());
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_tx_ring_wraparound_and_conservation() {
    let mut ring: TxRing<4> = TxRing::new(DEFAULT_MTU).expect("valid TX ring");
    let mut i = 0u32;
    while i < 5 {
        let do_submit: bool = kani::any();
        if do_submit {
            let addr = 0x0040_0000u64 + u64::from(i) * 0x1000;
            let _ = ring.submit(addr, 64, TxOffload::default());
        } else {
            let slot = ring.consumer();
            let _ = ring.mark_hw_complete(slot);
            let _ = ring.complete_one();
        }
        assert!(ring.in_flight() <= ring.capacity());
        assert_eq!(
            ring.total_submitted - ring.total_completed,
            ring.in_flight() as u64
        );
        assert!(ring.producer() < ring.capacity());
        assert!(ring.consumer() < ring.capacity());
        i += 1;
    }

    // Non-vacuous witness: fill ring, reject overflow, complete + wrap past slot 3.
    let mut w: TxRing<4> = TxRing::new(DEFAULT_MTU).expect("valid TX ring");
    for s in 0..4u64 {
        assert!(
            w.submit(0x0050_0000 + s * 0x1000, 128, TxOffload::default())
                .is_ok()
        );
    }
    assert_eq!(
        w.submit(0x0060_0000, 128, TxOffload::default()),
        Err(Rtl8126Error::RingFull)
    );
    assert_eq!(w.wrap_count, 1);
    assert!(w.mark_hw_complete(0).is_ok());
    assert!(matches!(w.complete_one(), Ok(Some(_))));
    assert!(w.submit(0x0070_0000, 128, TxOffload::default()).is_ok());
    assert_eq!(w.in_flight(), 4);
    assert_eq!(w.producer(), 1);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_rx_ring_wraparound_and_bounds() {
    let mut ring: RxRing<4> = RxRing::new(DEFAULT_MTU).expect("valid RX ring");
    let mut i = 0u32;
    while i < 5 {
        let do_post: bool = kani::any();
        if do_post {
            let addr = 0x0080_0000u64 + u64::from(i) * 0x1000;
            let _ = ring.post_buffer(addr, 2048);
        } else {
            let slot = ring.consumer();
            let _ = ring.hw_deliver(
                slot,
                64,
                RxOffloadResult::default(),
                0x1234,
                RssHashType::None,
            );
            let _ = ring.poll_one();
        }
        assert!(ring.in_flight() <= ring.capacity());
        assert_eq!(
            ring.total_posted - ring.total_received,
            ring.in_flight() as u64
        );
        assert!(ring.producer() < ring.capacity());
        assert!(ring.consumer() < ring.capacity());
        i += 1;
    }

    // Non-vacuous witness: zero-length buffer rejected; wraparound preserves conservation.
    let mut w: RxRing<4> = RxRing::new(DEFAULT_MTU).expect("valid RX ring");
    assert!(w.post_buffer(0x0090_0000, 0).is_err());
    for s in 0..4u64 {
        assert!(w.post_buffer(0x0090_0000 + s * 0x1000, 1536).is_ok());
    }
    assert_eq!(
        w.post_buffer(0x00A0_0000, 1536),
        Err(Rtl8126Error::RingFull)
    );
    assert_eq!(w.wrap_count, 1);
    assert!(
        w.hw_deliver(0, 64, RxOffloadResult::default(), 0x55, RssHashType::Ipv4)
            .is_ok()
    );
    assert!(matches!(w.poll_one(), Ok(Some(_))));
    assert!(w.post_buffer(0x00B0_0000, 1536).is_ok());
    assert_eq!(w.in_flight(), 4);
    assert_eq!(w.producer(), 1);
}

#[kani::proof]
fn kani_msix_bridge_vector_bounds_and_conservation() {
    let bridge: MsixIrqBridge<2> = MsixIrqBridge::new();
    let q: u8 = kani::any();
    let is_tx: bool = kani::any();
    let vec = if is_tx {
        MsixVector::TxQueue(q)
    } else {
        MsixVector::RxQueue(q)
    };

    if q >= 2 {
        assert_eq!(
            bridge.raise(vec),
            Err(Rtl8126Error::InvalidMsixVector { vector: q })
        );
        assert_eq!(
            bridge.drain(vec),
            Err(Rtl8126Error::InvalidMsixVector { vector: q })
        );
    } else {
        let masked: bool = kani::any();
        assert!(bridge.set_masked(vec, masked).is_ok());
        let before = bridge.wake_epoch();
        let woke = bridge.raise(vec).expect("in-bounds vector");
        assert_eq!(woke, !masked);
        assert_eq!(bridge.has_wakeup_since(before), !masked);
        assert_eq!(bridge.conservation_holds(vec), Ok(true));
        let drained = bridge.drain(vec).expect("in-bounds drain");
        assert_eq!(drained, 1);
        assert_eq!(bridge.is_pending(vec), Ok(false));
        assert_eq!(bridge.conservation_holds(vec), Ok(true));
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn kani_phy_fw_loader_cannot_bypass_validation() {
    let mut loader = PhyFirmwareLoader::new();
    let mut bus = InstantMmioBus;

    let case: u8 = kani::any();
    let bad_rev: u16 = kani::any();

    // Cannot bypass validation, upload, or verify directly from Idle.
    if (case & 3) == 0 {
        assert!(loader.validate_image(&[], bad_rev).is_err());
    } else if (case & 3) == 1 {
        assert!(loader.upload_chunk(&mut bus, &[0xAA]).is_err());
    } else {
        assert!(loader.finalize_verify(&[0xAA]).is_err());
    }
    assert!(!loader.is_ready());

    // Enter Validating via soft reset; malformed header fails closed and never reaches Ready.
    let mut l2 = PhyFirmwareLoader::new();
    assert!(l2.begin_reset(&mut bus).is_ok());
    assert!(matches!(l2.phase(), PhyFwPhase::Validating));

    const CHIP_REV: u16 = 0x8126;
    let mut img = [0u8; FW_HEADER_LEN + 1];
    img[0..8].copy_from_slice(&FW_MAGIC);
    img[8..10].copy_from_slice(&FW_FORMAT_VERSION.to_le_bytes());
    img[10..12].copy_from_slice(&CHIP_REV.to_le_bytes());
    img[12..16].copy_from_slice(&1u32.to_le_bytes());
    img[24] = 0x5A;

    if (case & 12) == 0 {
        // Wrong chip_rev (any rev != CHIP_REV).
        if bad_rev != CHIP_REV {
            img[10..12].copy_from_slice(&bad_rev.to_le_bytes());
            assert!(l2.validate_image(&img, CHIP_REV).is_err());
            assert!(matches!(l2.phase(), PhyFwPhase::Failed(_)));
        }
    } else if (case & 12) == 4 {
        // Non-zero reserved word.
        let bad_res: u32 = kani::any();
        if bad_res != 0 {
            img[20..24].copy_from_slice(&bad_res.to_le_bytes());
            assert!(l2.validate_image(&img, CHIP_REV).is_err());
            assert!(matches!(l2.phase(), PhyFwPhase::Failed(_)));
        }
    } else {
        // Truncated header.
        assert!(
            l2.validate_image(&img[..FW_HEADER_LEN - 1], CHIP_REV)
                .is_err()
        );
        assert!(matches!(l2.phase(), PhyFwPhase::Failed(_)));
    }
    assert!(!l2.is_ready());
}

#[kani::proof]
fn kani_poison_reads_fail_closed() {
    let raw: u32 = kani::any();
    let phy = crate::decode_phy_status(raw);
    let mdio = crate::decode_phyar_read(raw);
    if raw == u32::MAX {
        assert!(!phy.link_up);
        assert_eq!(phy.speed, None);
        assert_eq!(mdio, None);
    }
    // Non-vacuity witnesses for normal reads.
    assert!(
        crate::decode_phy_status(
            crate::regs::PHY_STS_LINK | crate::regs::PHY_STS_FULL_DUP | crate::regs::PHY_STS_5000M
        )
        .link_up
    );
    assert_eq!(
        crate::decode_phyar_read(crate::regs::PHYAR_FLAG | 0x1234),
        Some(0x1234)
    );
}
