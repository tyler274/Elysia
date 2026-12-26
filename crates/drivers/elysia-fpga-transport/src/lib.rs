//! Pure-safe `#![no_std]` (`+ alloc`) discrete PCIe/CXL/USB-JTAG FPGA
//! transport, PR/DFX slot coordinator, IOMMU region binding, preemption and
//! rollback state machine, and deterministic mock-fabric harness (`DAB-1434`,
//! Milestone M24.3).
//!
//! Composes directly with [`elysia_fpga_mgr`] for signed bitstream envelopes,
//! AXI/PR bridge decoupling, and IOMMU PR isolation, and with
//! [`elysia_hotplug_bus`] for surprise-removal and revocation gating.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod broker_link;
pub mod latch;
pub mod mock_fabric;
pub mod silicon_gate;
pub mod transport;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use broker_link::{
    FpgaSlotCoordinator, MAX_LEASE_TICKS, MAX_PR_SLOTS, SlotCoordinatorError, SlotEntry, SlotLease,
    SlotState,
};
pub use latch::{
    AtomicTransportLatch, MAX_LEASE_COUNT, MAX_TRANSPORT_EPOCH, TRANSPORT_EPOCH_SHIFT,
    TRANSPORT_LEASE_MASK, TRANSPORT_STATE_MASK, TransportLatchError, TransportLatchState,
    pack_transport_word, unpack_transport_word,
};
pub use mock_fabric::{FaultInjection, MockFpgaFabric, MockTpm2Sink};
pub use silicon_gate::{HARDWARE_GATES, SiliconGateEntry, SiliconGateStatus};
pub use transport::{
    CxlFpgaConfig, CxlMode, MAX_JTAG_CHUNK_BYTES, MAX_TRANSPORT_BAR_LEN,
    PCI_CLASS_PROCESSING_ACCEL, PCI_VENDOR_ALTERA, PCI_VENDOR_LATTICE, PCI_VENDOR_XILINX,
    PcieFpgaConfig, TRANSPORT_MMIO_POISON_32, TRANSPORT_MMIO_POISON_64, TransportEndpoint,
    TransportError, TransportKind, TransportOps, UsbJtagConfig, is_poisoned_mmio32,
    is_poisoned_mmio64, validate_cxl_config, validate_pcie_config, validate_usb_jtag_config,
};
