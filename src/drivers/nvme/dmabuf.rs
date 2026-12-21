#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Thin kernel glue binding attached PCIe NVMe controllers to the pure-safe
//! [`dmabuf_nvme::dispatch::NvmeDmabufDispatch`] state machine.

use dmabuf_nvme::acs_iommu::PciBdf;
pub use dmabuf_nvme::dispatch::{NvmeDmabufDispatch, NvmeDmabufSnapshot};
use dmabuf_nvme::uapi::DmabufError;

use crate::sync::SpinLock;

static NVME_DMABUF: SpinLock<NvmeDmabufDispatch> = SpinLock::new(NvmeDmabufDispatch::new());

/// Registers an attached PCIe NVMe controller's BDF in the global `dmabuf-nvme`
/// dispatch table. Called from `probe_pci_nvme()`.
pub fn register_pci_controller(
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
) -> Result<usize, DmabufError> {
    let bdf = PciBdf::new(segment, bus, device, function)?;
    NVME_DMABUF.lock_save_irq().register_controller(bdf)
}

/// Returns a snapshot of the global `dmabuf-nvme` dispatch table.
#[must_use]
pub fn snapshot() -> NvmeDmabufSnapshot {
    NVME_DMABUF.lock_save_irq().snapshot()
}
