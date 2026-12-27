// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for `elysia-vfio-mdev`.

use vfio_mdev::MdevError;
use vfio_mdev::latch::{AtomicMdevLatch, pack_mdev_latch, unpack_mdev_latch};
use vfio_mdev::lifecycle::{MdevBus, MdevState, MdevUuid};
use vfio_mdev::pci_cfg::{
    MAX_MSIX_VECTORS, MsixTable, PCI_BAR_COUNT, PCI_CAP_ID_MSIX, PCI_CAP_PTR_START,
    PCI_CMD_BUS_MASTER, PCI_CMD_MEMORY_SPACE, VirtualPciConfig,
};
use vfio_mdev::policy::{
    AttachDecision, HostRestoreState, PCI_CLASS_DISPLAY, PCI_CLASS_MASS_STORAGE,
    PCI_DEVICE_NVME_PRIMARY, PCI_DEVICE_NVME_SECONDARY, PCI_DEVICE_RTX4090_AUDIO,
    PCI_DEVICE_RTX4090_GPU, PCI_VENDOR_NVIDIA, PCI_VENDOR_SAMSUNG, RestoreEvent, VgpuAttachRequest,
    advance_restore_state, check_vgpu_attach,
};

#[test]
fn mdev_lifecycle_exclusive_binding_and_faults() {
    let mut bus = MdevBus::new();
    let nil = MdevUuid([0; 16]);
    let u1 = MdevUuid([1; 16]);
    assert_eq!(bus.create(nil, 0x0100, 0), Err(MdevError::InvalidUuid));
    assert!(bus.create(u1, 0x0100, 0).is_ok());
    assert_eq!(bus.create(u1, 0x0100, 0), Err(MdevError::DuplicateUuid));
    assert_eq!(bus.attach(u1, 0), Err(MdevError::InvalidVmId));
    assert!(bus.attach(u1, 7).is_ok());
    assert_eq!(bus.attach(u1, 8), Err(MdevError::AlreadyAttached));
    assert_eq!(bus.detach(u1, 8), Err(MdevError::NotAttachedByOwner));
    assert_eq!(bus.destroy(u1), Err(MdevError::StillAttached));
    assert!(bus.detach(u1, 7).is_ok());
    assert!(bus.fault(u1).is_ok());
    assert_eq!(bus.attach(u1, 7), Err(MdevError::DeviceFaulted));
    assert!(bus.destroy(u1).is_ok());
    assert_eq!(bus.get(u1).unwrap().state, MdevState::Destroyed);
    assert_eq!(bus.live_count(), 0);
}

#[test]
fn pci_type0_cfg_bar_sizing_and_msix() {
    let mut sizes = [0u64; PCI_BAR_COUNT];
    sizes[0] = 16 * 1024 * 1024;
    let mut cfg = VirtualPciConfig::new(
        PCI_VENDOR_NVIDIA,
        PCI_DEVICE_RTX4090_GPU,
        PCI_CLASS_DISPLAY,
        0x00,
        sizes,
        4,
    )
    .unwrap();
    assert_eq!(
        cfg.read_u32(0).unwrap(),
        u32::from(PCI_VENDOR_NVIDIA) | (u32::from(PCI_DEVICE_RTX4090_GPU) << 16)
    );
    // Read-only ID writes are ignored.
    cfg.write_u32(0, 0xDEAD_BEEF).unwrap();
    assert_eq!(
        cfg.read_u32(0).unwrap(),
        u32::from(PCI_VENDOR_NVIDIA) | (u32::from(PCI_DEVICE_RTX4090_GPU) << 16)
    );
    // MSI-X capability present at 0x40.
    let cap = cfg.read_u32(usize::from(PCI_CAP_PTR_START)).unwrap();
    assert_eq!((cap & 0xFF) as u8, PCI_CAP_ID_MSIX);

    // Command register gating.
    assert!(!cfg.mem_decode_enabled());
    assert!(!cfg.bus_master_enabled());
    cfg.write_u32(4, u32::from(PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER))
        .unwrap();
    assert!(cfg.mem_decode_enabled());
    assert!(cfg.bus_master_enabled());

    // BAR0 sizing probe.
    cfg.write_u32(0x10, u32::MAX).unwrap();
    assert_eq!(cfg.read_u32(0x10).unwrap(), !(16 * 1024 * 1024 - 1));
    assert!(cfg.write_u32(0x10, 0x1000).is_err());
    cfg.write_u32(0x10, 0x2000_0000).unwrap();
    assert_eq!(cfg.read_u32(0x10).unwrap(), 0x2000_0000);

    // MSI-X bounds, mask, and PBA pending.
    assert!(MsixTable::new(0).is_err());
    assert!(MsixTable::new(MAX_MSIX_VECTORS + 1).is_err());
    assert!(cfg.msix_mut().raise(9).is_err());
    assert!(!cfg.msix_mut().raise(0).unwrap());
    assert!(cfg.msix().is_pending(0).unwrap());
    cfg.msix_mut().set_enabled(true);
    cfg.msix_mut().write_entry(0, 0xFEE0_0000, 0x42, 0).unwrap();
    assert!(cfg.msix_mut().raise(0).unwrap());
    assert!(!cfg.msix().is_pending(0).unwrap());
}

#[test]
fn policy_denylist_opt_in_restore_and_latch() {
    for dev in [PCI_DEVICE_NVME_PRIMARY, PCI_DEVICE_NVME_SECONDARY] {
        assert_eq!(
            check_vgpu_attach(VgpuAttachRequest {
                vendor_id: PCI_VENDOR_SAMSUNG,
                device_id: dev,
                base_class: PCI_CLASS_MASS_STORAGE,
                is_rpool_backing: false,
                is_host_boot_backing: false,
                opt_in_mediated: true,
                host_restore_armed: true,
            }),
            Err(MdevError::HostStorageDenied)
        );
    }
    assert_eq!(
        check_vgpu_attach(VgpuAttachRequest {
            vendor_id: PCI_VENDOR_NVIDIA,
            device_id: PCI_DEVICE_RTX4090_GPU,
            base_class: PCI_CLASS_DISPLAY,
            is_rpool_backing: true,
            is_host_boot_backing: false,
            opt_in_mediated: true,
            host_restore_armed: true,
        }),
        Err(MdevError::HostStorageDenied)
    );
    assert_eq!(
        check_vgpu_attach(VgpuAttachRequest {
            vendor_id: PCI_VENDOR_NVIDIA,
            device_id: PCI_DEVICE_RTX4090_GPU,
            base_class: PCI_CLASS_DISPLAY,
            is_rpool_backing: false,
            is_host_boot_backing: false,
            opt_in_mediated: false,
            host_restore_armed: true,
        }),
        Err(MdevError::MediatedOptInRequired)
    );
    assert_eq!(
        check_vgpu_attach(VgpuAttachRequest {
            vendor_id: PCI_VENDOR_NVIDIA,
            device_id: PCI_DEVICE_RTX4090_AUDIO,
            base_class: 0x04,
            is_rpool_backing: false,
            is_host_boot_backing: false,
            opt_in_mediated: true,
            host_restore_armed: true,
        }),
        Ok(AttachDecision::AllowMediatedWithRestore)
    );

    let s =
        advance_restore_state(HostRestoreState::HostBound, RestoreEvent::EnterMediated).unwrap();
    let s = advance_restore_state(s, RestoreEvent::BeginTeardown).unwrap();
    assert!(advance_restore_state(s, RestoreEvent::RebindHost).is_err());
    let s = advance_restore_state(s, RestoreEvent::FlrComplete).unwrap();
    let s = advance_restore_state(s, RestoreEvent::RebindHost).unwrap();
    assert_eq!(s, HostRestoreState::HostBound);

    let (f, e) = unpack_mdev_latch(pack_mdev_latch(true, 17));
    assert!(f && e == 17);
    let latch = AtomicMdevLatch::new();
    latch.bump_epoch();
    latch.latch_fault();
    latch.bump_epoch();
    assert!(latch.snapshot().0);
}
