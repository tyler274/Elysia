//! Zero-`kani::assume` Kani verification harnesses for Elysia `drm-intel`.

use crate::{GucSubmissionRing, IntelDisplayPipe, XE_PTE_ADDR_MASK, XeDevice, XePte, XeVmBindOp};

#[kani::proof]
fn xe_pte_roundtrip_and_alignment() {
    let phys: u64 = kani::any();
    let writable: bool = kani::any();
    if let Ok(pte) = XePte::encode(phys, writable) {
        assert_eq!(phys & !XE_PTE_ADDR_MASK, 0);
        assert_eq!(pte.phys_addr(), phys);
        assert!(pte.is_present());
        assert_eq!(pte.is_writable(), writable);
    } else {
        assert!((phys & !XE_PTE_ADDR_MASK) != 0);
    }
}

#[kani::proof]
fn xe_guc_ring_never_overflows_capacity() {
    let mut guc = GucSubmissionRing::new(4).unwrap();
    let mut ok = 0u32;
    let mut i = 0;
    while i < 5 {
        if guc.enqueue().is_ok() {
            ok += 1;
        }
        i += 1;
    }
    assert_eq!(ok, 3);
    assert_eq!(guc.queued(), 3);
    assert_eq!(guc.retire(10), 3);
    assert_eq!(guc.queued(), 0);
}

#[kani::proof]
fn xe_vm_bind_rejects_unknown_handle() {
    let h: u32 = kani::any();
    let mut dev: XeDevice<2, 2, 2> = XeDevice::new(1024 * 1024).unwrap();
    let res = dev.vm_bind(XeVmBindOp::Map {
        addr: 0x10_0000,
        range: 4096,
        bo_handle: h,
        bo_offset: 0,
    });
    assert!(res.is_err());
    assert!(dev.vm.is_empty());
}

#[kani::proof]
fn xe_display_pipe_stride_aligned_64() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let stride: u32 = kani::any();
    let mut pipe = IntelDisplayPipe::disabled(0);
    if pipe.enable(w, h, stride).is_ok() {
        assert!(w > 0 && h > 0);
        assert!(stride >= w);
        assert_eq!(stride & 63, 0);
    }
}

#[kani::proof]
fn xe_exec_rolls_back_guc_on_invalid_job() {
    let mut dev: XeDevice<2, 2, 2> = XeDevice::new(1024 * 1024).unwrap();
    assert!(dev.exec(1, 0, 10).is_ok());
    let head_before = dev.guc.head();
    let tail_before = dev.guc.tail();
    assert_eq!(dev.guc.queued(), 1);
    assert!(dev.exec(0, 0, 11).is_err());
    assert_eq!(dev.guc.queued(), 1);
    assert_eq!(dev.guc.head(), head_before);
    assert_eq!(dev.guc.tail(), tail_before);
}
