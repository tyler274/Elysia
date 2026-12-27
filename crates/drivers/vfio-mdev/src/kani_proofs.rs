// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani harnesses for `elysia-vfio-mdev`.

use crate::latch::{MAX_MDEV_EPOCH, pack_mdev_latch, unpack_mdev_latch};
use crate::pci_cfg::{
    MAX_MSIX_VECTORS, MsixTable, PCI_BAR_MIN_SIZE, VirtualBar, validate_msix_count,
};
use crate::policy::{
    AttachDecision, HostRestoreState, PCI_CLASS_MASS_STORAGE, RestoreEvent, VgpuAttachRequest,
    advance_restore_state, check_vgpu_attach, is_protected_host_nvme, is_rtx4090_function,
};

#[kani::proof]
fn kani_mdev_latch_roundtrip() {
    let faulted: bool = kani::any();
    let epoch: u64 = kani::any();
    let clamped = if epoch > MAX_MDEV_EPOCH {
        MAX_MDEV_EPOCH
    } else {
        epoch
    };
    let word = pack_mdev_latch(faulted, epoch);
    let (f2, e2) = unpack_mdev_latch(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, clamped);
}

#[kani::proof]
fn kani_vgpu_policy_denylist_unconditional() {
    let req = VgpuAttachRequest {
        vendor_id: kani::any(),
        device_id: kani::any(),
        base_class: kani::any(),
        is_rpool_backing: kani::any(),
        is_host_boot_backing: kani::any(),
        opt_in_mediated: kani::any(),
        host_restore_armed: kani::any(),
    };
    let res = check_vgpu_attach(req);
    if is_protected_host_nvme(req.vendor_id, req.device_id)
        || req.base_class == PCI_CLASS_MASS_STORAGE
        || req.is_rpool_backing
        || req.is_host_boot_backing
    {
        assert!(res.is_err());
    } else if is_rtx4090_function(req.vendor_id, req.device_id) {
        if req.opt_in_mediated && req.host_restore_armed {
            assert_eq!(res, Ok(AttachDecision::AllowMediatedWithRestore));
        } else {
            assert!(res.is_err());
        }
    } else {
        assert_eq!(res, Ok(AttachDecision::Allow));
    }
}

#[kani::proof]
fn kani_bar_sizing_and_alignment() {
    let size: u64 = kani::any();
    let base: u64 = kani::any();
    if VirtualBar::validate(size, base).is_ok() && size > 0 {
        assert!(size >= PCI_BAR_MIN_SIZE);
        assert!(size.is_power_of_two());
        assert!(base.is_multiple_of(size));
        assert!(base.checked_add(size).is_some());
    }
}

#[kani::proof]
fn kani_msix_bounds() {
    let count: u16 = kani::any();
    if validate_msix_count(count).is_ok() {
        assert!(count > 0 && count <= MAX_MSIX_VECTORS);
    }
    let mut table = MsixTable::new(4).unwrap();
    assert_eq!(table.len(), 4);
    let idx: u16 = kani::any();
    if table.raise(idx).is_ok() {
        assert!(idx < 4);
    }
}

#[kani::proof]
fn kani_restore_fsm_no_skip_flr() {
    let res = advance_restore_state(HostRestoreState::MediatedActive, RestoreEvent::RebindHost);
    assert!(res.is_err());
    let res2 = advance_restore_state(HostRestoreState::FlrPending, RestoreEvent::RebindHost);
    assert!(res2.is_err());
    let res3 = advance_restore_state(HostRestoreState::Faulted, RestoreEvent::EnterMediated);
    assert!(res3.is_err());
}
