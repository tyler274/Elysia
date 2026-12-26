//! Pure-safe `#![no_std]` (`+ alloc`) PCIe surprise/graceful hotplug,
//! Thunderbolt/USB4 tunnel teardown, NVMe surprise-pull queue abort, CXL memory
//! hot-swap, and strict IOMMU revocation state machines (`DAB-1429`, `M23.2`).
//!
//! Composes directly with [`iommu::quarantine`] and [`pci`] so DMA pages and
//! CXL regions cannot be reused until the matching IOMMU completion-wait fence
//! is acknowledged.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod cxl_swap;
pub mod latch;
pub mod nvme_abort;
pub mod pcie_slot;
pub mod tbt_usb4;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use cxl_swap::{CxlHotSwapCoordinator, CxlHotSwapError, CxlRegionState};
pub use latch::{
    AtomicBusHotplugLatch, EPOCH_SHIFT, HotplugLatchError, HotplugLatchState, MAX_EPOCH,
    STATE_MASK, pack_hotplug_word, unpack_hotplug_word,
};
pub use nvme_abort::{
    MAX_INFLIGHT_CMDS, NVME_STATUS_ABORTED_SURPRISE, NvmeAbortError, NvmeQueueAbortTracker,
    NvmeQueueState,
};
pub use pcie_slot::{
    MMIO_POISON_16, MMIO_POISON_32, PCI_CAP_ID_PCIE, PCIE_EXP_SLOTCAP_OFF, PCIE_EXP_SLOTCTL_OFF,
    PCIE_EXP_SLOTSTA_OFF, SLOT_CTL_DLLSCE, SLOT_CTL_HPIE, SLOT_CTL_PCC, SLOT_CTL_PDCE,
    SLOT_STA_ABP, SLOT_STA_ALL_RW1C, SLOT_STA_CC, SLOT_STA_DLLSC, SLOT_STA_MRLSC, SLOT_STA_MRLSS,
    SLOT_STA_PDC, SLOT_STA_PDS, SLOT_STA_PFD, SlotError, SlotEvent, SlotLifecycleState,
    SlotStateMachine, build_power_off_slot_ctl, decode_slot_event, is_surprise_removed_u16,
    is_surprise_removed_u32,
};
pub use tbt_usb4::{MAX_TBT_TUNNELS, TbtDomainTeardown, TbtError, TunnelKind, TunnelState};
