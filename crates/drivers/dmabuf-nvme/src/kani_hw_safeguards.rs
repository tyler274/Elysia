//! Zero-`kani::assume` bounded model-checking proofs for `hw_safeguards`.

use crate::hw_safeguards::{
    AtomicDmaCompletionLatch, DmaCompletionState, DmaPollStatus, MMIO_POISON_U32, MMIO_POISON_U64,
    PCI_VENDOR_POISON_U16, SgDescRaw, SgDescSnapshot, check_mmio_u32, check_mmio_u64,
    check_pci_vendor_u16, poll_dma_completion_bounded,
};
use crate::uapi::{DmabufError, NVME_CTRL_PAGE_SIZE};

#[kani::proof]
fn kani_hw_mmio_and_vendor_poison_rejected() {
    let v32: u32 = kani::any();
    let v64: u64 = kani::any();
    let vendor: u16 = kani::any();
    assert_eq!(check_mmio_u32(v32).is_err(), v32 == MMIO_POISON_U32);
    assert_eq!(check_mmio_u64(v64).is_err(), v64 == MMIO_POISON_U64);
    assert_eq!(
        check_pci_vendor_u16(vendor).is_err(),
        vendor == 0 || vendor == PCI_VENDOR_POISON_U16
    );
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_hw_sg_snapshot_single_entry_bounds() {
    let dma_addr: u64 = kani::any();
    let byte_len: u32 = kani::any();
    let bar_base: u64 = kani::any();
    let bar_len: u64 = kani::any();
    let max_bytes: u64 = kani::any();

    let res = SgDescSnapshot::capture_once(
        |_| {
            Some(SgDescRaw {
                dma_addr,
                byte_len,
                flags: 0,
            })
        },
        1,
        bar_base,
        bar_len,
        max_bytes,
        1,
    );

    if let Ok(snap) = res {
        assert_eq!(snap.len(), 1);
        assert!(bar_base != MMIO_POISON_U64);
        assert!(bar_len > 0 && bar_len != MMIO_POISON_U64);
        assert!(dma_addr != MMIO_POISON_U64);
        assert!(byte_len > 0 && byte_len != MMIO_POISON_U32);
        assert!((dma_addr & (NVME_CTRL_PAGE_SIZE - 1)) == 0);
        let bar_end = bar_base.checked_add(bar_len).unwrap();
        let entry_end = dma_addr.checked_add(u64::from(byte_len)).unwrap();
        assert!(dma_addr >= bar_base && entry_end <= bar_end);
        assert!(snap.total_bytes() == u64::from(byte_len));
        assert!(snap.total_bytes() <= max_bytes);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_hw_sg_snapshot_two_entries_disjoint() {
    let a_addr: u64 = kani::any();
    let a_len: u32 = kani::any();
    let b_addr: u64 = kani::any();
    let b_len: u32 = kani::any();

    let res = SgDescSnapshot::capture_once(
        |i| {
            if i == 0 {
                Some(SgDescRaw {
                    dma_addr: a_addr,
                    byte_len: a_len,
                    flags: 0,
                })
            } else {
                Some(SgDescRaw {
                    dma_addr: b_addr,
                    byte_len: b_len,
                    flags: 0,
                })
            }
        },
        2,
        0x10_0000,
        0x10_0000,
        0x10_0000,
        42,
    );
    if let Ok(snap) = res {
        let a_end = a_addr + u64::from(a_len);
        let b_end = b_addr + u64::from(b_len);
        assert!(a_end <= b_addr || b_end <= a_addr);
        assert_eq!(snap.total_bytes(), u64::from(a_len) + u64::from(b_len));
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_hw_poll_bounded_and_poison_aborts() {
    let status: u32 = kani::any();
    let phase: u32 = kani::any();
    let max_iters: u32 = if kani::any() { 0 } else { 3 };
    let res = poll_dma_completion_bounded(|| status, phase, max_iters);
    if max_iters == 0 {
        assert_eq!(res, DmaPollStatus::TimedOut);
    } else if status == MMIO_POISON_U32 {
        assert_eq!(res, DmaPollStatus::Poisoned);
    } else if (status & 1) == (phase & 1) {
        assert_eq!(res, DmaPollStatus::Ready(status));
    } else {
        assert_eq!(res, DmaPollStatus::TimedOut);
    }
    let _ = DmabufError::NoDev;
}

#[kani::proof]
fn kani_hw_completion_latch_monotonic() {
    let latch = AtomicDmaCompletionLatch::new();
    let s1 = if kani::any() {
        latch.record_fault()
    } else {
        latch.record_complete()
    };
    let s2 = if kani::any() {
        latch.record_fault()
    } else {
        latch.record_complete()
    };
    assert!((s2 as u8) >= (s1 as u8));
    if s1 == DmaCompletionState::FaultLatched {
        assert_eq!(s2, DmaCompletionState::FaultLatched);
    }
}
