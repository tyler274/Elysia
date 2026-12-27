// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Multi-tenant vGPU attachment policy honoring the M28.6 fail-closed
//! host-storage denylist and RTX 4090 opt-in mediated host-restore tracking.

use crate::MdevError;

/// Samsung PCI vendor ID.
pub const PCI_VENDOR_SAMSUNG: u16 = 0x144D;
/// Primary protected host NVMe device ID (`144d:a80a`).
pub const PCI_DEVICE_NVME_PRIMARY: u16 = 0xA80A;
/// Secondary protected host NVMe device ID (`144d:a80c`).
pub const PCI_DEVICE_NVME_SECONDARY: u16 = 0xA80C;
/// PCI base class: Mass Storage Controller.
pub const PCI_CLASS_MASS_STORAGE: u8 = 0x01;
/// PCI base class: Display Controller.
pub const PCI_CLASS_DISPLAY: u8 = 0x03;
/// NVIDIA PCI vendor ID.
pub const PCI_VENDOR_NVIDIA: u16 = 0x10DE;
/// NVIDIA GeForce RTX 4090 GPU function (`10de:2684`).
pub const PCI_DEVICE_RTX4090_GPU: u16 = 0x2684;
/// NVIDIA GeForce RTX 4090 HDMI Audio companion function (`10de:22ba`).
pub const PCI_DEVICE_RTX4090_AUDIO: u16 = 0x22BA;

/// Result of evaluating a multi-tenant vGPU attachment request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachDecision {
    /// Device is permitted for mediated attachment.
    Allow,
    /// RTX 4090 function permitted strictly in opt-in mediated mode with host restore armed.
    AllowMediatedWithRestore,
}

/// Attachment request evaluated by `check_vgpu_attach`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VgpuAttachRequest {
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// PCI base class byte.
    pub base_class: u8,
    /// True when the device backs `rpool`.
    pub is_rpool_backing: bool,
    /// True when the device backs host boot partitions (`/boot` / ESP).
    pub is_host_boot_backing: bool,
    /// True when caller explicitly opted into mediated RTX 4090 sharing.
    pub opt_in_mediated: bool,
    /// True when safe host-driver restore tracking is armed before detach.
    pub host_restore_armed: bool,
}

/// Return `true` when the PCI IDs identify a protected host NVMe controller.
#[must_use]
pub const fn is_protected_host_nvme(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == PCI_VENDOR_SAMSUNG
        && (device_id == PCI_DEVICE_NVME_PRIMARY || device_id == PCI_DEVICE_NVME_SECONDARY)
}

/// Return `true` when the PCI IDs identify an RTX 4090 GPU or audio function.
#[must_use]
pub const fn is_rtx4090_function(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == PCI_VENDOR_NVIDIA
        && (device_id == PCI_DEVICE_RTX4090_GPU || device_id == PCI_DEVICE_RTX4090_AUDIO)
}

/// Fail-closed multi-tenant vGPU attachment check honoring M28.6 denylists.
pub const fn check_vgpu_attach(req: VgpuAttachRequest) -> Result<AttachDecision, MdevError> {
    if is_protected_host_nvme(req.vendor_id, req.device_id)
        || req.base_class == PCI_CLASS_MASS_STORAGE
        || req.is_rpool_backing
        || req.is_host_boot_backing
    {
        return Err(MdevError::HostStorageDenied);
    }
    if is_rtx4090_function(req.vendor_id, req.device_id) {
        if !req.opt_in_mediated || !req.host_restore_armed {
            return Err(MdevError::MediatedOptInRequired);
        }
        return Ok(AttachDecision::AllowMediatedWithRestore);
    }
    Ok(AttachDecision::Allow)
}

/// Host driver restoration lifecycle state (enforces FLR before rebind).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostRestoreState {
    /// Device is safely bound to the host driver.
    HostBound,
    /// Mediated device slices are active on guest VMs.
    MediatedActive,
    /// Guest detached; PCIe FLR must complete before host rebind.
    FlrPending,
    /// FLR completed and device returned cleanly to the host driver.
    RestoredToHost,
    /// Permanent fault; manual intervention required.
    Faulted,
}

/// Events driving `advance_restore_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreEvent {
    /// Start mediated sharing from host-bound state.
    EnterMediated,
    /// All guest VMs detached; enter FLR-pending state.
    BeginTeardown,
    /// Hardware PCIe FLR completed cleanly.
    FlrComplete,
    /// Rebind device back to host driver after FLR.
    RebindHost,
    /// Unrecoverable reset or hardware fault.
    Fault,
}

/// Enforce strict FLR-before-host-rebind restoration sequencing.
pub const fn advance_restore_state(
    state: HostRestoreState,
    event: RestoreEvent,
) -> Result<HostRestoreState, MdevError> {
    if matches!(event, RestoreEvent::Fault) {
        return Ok(HostRestoreState::Faulted);
    }
    match (state, event) {
        (HostRestoreState::HostBound, RestoreEvent::EnterMediated) => {
            Ok(HostRestoreState::MediatedActive)
        }
        (HostRestoreState::MediatedActive, RestoreEvent::BeginTeardown) => {
            Ok(HostRestoreState::FlrPending)
        }
        (HostRestoreState::FlrPending, RestoreEvent::FlrComplete) => {
            Ok(HostRestoreState::RestoredToHost)
        }
        (HostRestoreState::RestoredToHost, RestoreEvent::RebindHost) => {
            Ok(HostRestoreState::HostBound)
        }
        _ => Err(MdevError::InvalidRestoreTransition),
    }
}
