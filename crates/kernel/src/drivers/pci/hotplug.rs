#![forbid(unsafe_code)]
//! Pure-safe kernel PCIe hotplug and IOMMU revocation hook (`DAB-1429`, `M23.2`).
//!
//! Bridges [`elysia_hotplug_bus`] onto Elysia's existing PCIe config accessors
//! and AMD-Vi invalidation entry points without introducing any `unsafe` code.

pub use elysia_hotplug_bus::*;

use elysia_lib::{error::Result, pci::PciBdf};

use super::{config_read16, config_read32, config_write16};
use crate::drivers::iommu::amd_vi;

/// Reads `SlotSta` for a PCIe hotplug bridge at capability offset `pcie_cap_off`
/// and decodes the prioritized [`SlotEvent`], checking 32-bit vendor/device
/// presence first to catch `0xFFFF_FFFF` surprise removal immediately.
pub fn read_slot_event(bdf: PciBdf, pcie_cap_off: u16, prev_present: bool) -> SlotEvent {
    let vd = config_read32(bdf, 0x00);
    if is_surprise_removed_u32(vd) {
        return SlotEvent::SurpriseRemoved;
    }
    let Some(sta_off) = pcie_cap_off.checked_add(PCIE_EXP_SLOTSTA_OFF) else {
        return SlotEvent::SurpriseRemoved;
    };
    let sta = config_read16(bdf, sta_off);
    decode_slot_event(sta, prev_present)
}

/// Powers down a hotplug slot and disables hotplug interrupt enables.
/// Returns `false` if the slot already returned `0xFFFF` poison.
pub fn quiesce_slot_power(bdf: PciBdf, pcie_cap_off: u16) -> bool {
    let Some(ctl_off) = pcie_cap_off.checked_add(PCIE_EXP_SLOTCTL_OFF) else {
        return false;
    };
    let cur = config_read16(bdf, ctl_off);
    if is_surprise_removed_u16(cur) {
        return false;
    }
    config_write16(bdf, ctl_off, build_power_off_slot_ctl(cur));
    true
}

/// Executes a full AMD-Vi domain IOTLB invalidation fence for `domain_id`
/// before permitting DMA buffer or CXL region reuse.
pub fn revoke_device_iommu(domain_id: u16) -> Result<()> {
    amd_vi::invalidate_domain_all(domain_id)
}
