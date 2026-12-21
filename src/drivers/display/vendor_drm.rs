#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Minimal kernel glue dispatching AMD (`drm-amd`), Intel (`drm-intel`), and
//! Adreno (`drm-msm`) display backends on top of [`drm`]. NVIDIA (`0x10DE`)
//! remains owned by `crate::drivers::gpu::nvidia`.

use alloc::boxed::Box;
use drm::dma_buf::{DmaBufObject, validate_sync_flags};
use drm_amd::{AMD_PCI_VENDOR_ID, AmdGpuDevice, AmdGpuIpProfile};
use drm_intel::{INTEL_PCI_VENDOR_ID, XeDevice};
use drm_msm::{MsmDevice, MsmGpuProfile};

use crate::sync::SpinLock;

const BO_MAX: usize = 16;
const VM_MAX: usize = 16;
const JOB_MAX: usize = 16;

enum VendorBackend {
    Dormant,
    Amd(Box<AmdGpuDevice<BO_MAX, VM_MAX, JOB_MAX>>),
    Intel(Box<XeDevice<BO_MAX, VM_MAX, JOB_MAX>>),
    Msm(Box<MsmDevice<BO_MAX, JOB_MAX>>),
}

static VENDOR_DRM: SpinLock<VendorBackend> = SpinLock::new(VendorBackend::Dormant);

/// Attaches the AMD `drm-amd` backend for a discovered PCI `0x1002` GPU.
pub fn attach_amd_igpu(device_id: u16) -> Result<(), drm_amd::AmdError> {
    let mut profile = AmdGpuIpProfile::cyrene_radeon_610m();
    if device_id != 0 {
        profile.device_id = device_id;
    }
    let dev = AmdGpuDevice::new(profile)?;
    *VENDOR_DRM.lock_save_irq() = VendorBackend::Amd(Box::new(dev));
    Ok(())
}

/// Attaches the Intel `drm-intel` (`xe`) backend for a discovered PCI `0x8086` GPU.
pub fn attach_intel_gpu(_device_id: u16) -> Result<(), drm_intel::XeError> {
    let dev = XeDevice::new(1 << 30)?;
    *VENDOR_DRM.lock_save_irq() = VendorBackend::Intel(Box::new(dev));
    Ok(())
}

/// Attaches the Qualcomm Adreno `drm-msm` backend.
pub fn attach_msm_gpu(profile: MsmGpuProfile) -> Result<(), drm_msm::MsmError> {
    let dev = MsmDevice::new(profile, 1 << 30)?;
    *VENDOR_DRM.lock_save_irq() = VendorBackend::Msm(Box::new(dev));
    Ok(())
}

/// Maps a PCI vendor ID to its pure-safe DRM driver name (`0x1002` / `0x8086`).
pub const fn pci_vendor_driver_name(vendor_id: u16) -> Option<&'static str> {
    match vendor_id {
        AMD_PCI_VENDOR_ID => Some("amdgpu"),
        INTEL_PCI_VENDOR_ID => Some("xe"),
        _ => None,
    }
}

/// Returns the active vendor DRM driver name and description, if attached.
#[must_use]
pub fn active_driver_identity() -> Option<(&'static str, &'static str)> {
    match &*VENDOR_DRM.lock_save_irq() {
        VendorBackend::Dormant => None,
        VendorBackend::Amd(_) => Some(("amdgpu", "Elysia AMDGPU DRM driver")),
        VendorBackend::Intel(_) => Some(("xe", "Elysia Intel Xe DRM driver")),
        VendorBackend::Msm(_) => Some(("msm", "Elysia Adreno MSM DRM driver")),
    }
}

/// Returns whether a pure-safe vendor DRM backend is currently active.
#[must_use]
pub fn is_active() -> bool {
    !matches!(&*VENDOR_DRM.lock_save_irq(), VendorBackend::Dormant)
}

/// Exports a `drm::dma_buf` descriptor and validates `DMA_BUF_IOCTL_SYNC` flags.
pub fn export_dmabuf(
    backing_id: u64,
    size: u64,
    writable: bool,
) -> Result<DmaBufObject<8, 8>, drm::dma_buf::DmaBufError> {
    DmaBufObject::export(backing_id, size, writable)
}

/// Validates `DMA_BUF_IOCTL_SYNC` flags via `drm::dma_buf`.
pub const fn validate_dmabuf_sync(flags: u64) -> Result<(), drm::dma_buf::DmaBufError> {
    validate_sync_flags(flags)
}
