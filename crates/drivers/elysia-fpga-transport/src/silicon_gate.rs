//! Honest `[hardware-blocked]` bring-up gate matrix for discrete FPGA silicon
//! (`DAB-1434`, Milestone M24.3).

/// Verification status for a discrete FPGA silicon validation gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiliconGateStatus {
    /// Verified deterministically under host mock-fabric, Kani, Loom, and Miri.
    MockVerified,
    /// Blocked on absent physical discrete FPGA hardware in CI/lab.
    HardwareBlocked,
}

/// One silicon bring-up gate entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiliconGateEntry {
    /// Short stable gate identifier.
    pub id: &'static str,
    /// Target transport or hardware subsystem.
    pub transport: &'static str,
    /// Current status.
    pub status: SiliconGateStatus,
    /// Concise factual note explaining coverage or blocker.
    pub note: &'static str,
}

/// Discrete FPGA silicon validation matrix (`DAB-1434`).
pub const HARDWARE_GATES: &[SiliconGateEntry] = &[
    SiliconGateEntry {
        id: "M24.3-MOCK-TRANSPORT",
        transport: "MockFpgaFabric",
        status: SiliconGateStatus::MockVerified,
        note: "PCIe/CXL/USB-JTAG validators, fault injection, PR slot preemption/rollback verified on host",
    },
    SiliconGateEntry {
        id: "M24.3-PCIE-ALVEO",
        transport: "PCIe BAR (AMD/Xilinx)",
        status: SiliconGateStatus::HardwareBlocked,
        note: "[hardware-blocked] requires physical discrete PCIe FPGA card on host PCIe slot",
    },
    SiliconGateEntry {
        id: "M24.3-PCIE-AGILEX",
        transport: "PCIe BAR (Intel/Altera)",
        status: SiliconGateStatus::HardwareBlocked,
        note: "[hardware-blocked] requires physical discrete Intel/Altera FPGA card",
    },
    SiliconGateEntry {
        id: "M24.3-CXL-TYPE2",
        transport: "CXL FlexBus Type-2",
        status: SiliconGateStatus::HardwareBlocked,
        note: "[hardware-blocked] requires CXL 2.0+ host root port and physical Type-2 FPGA endpoint",
    },
    SiliconGateEntry {
        id: "M24.3-USB-JTAG",
        transport: "USB-JTAG",
        status: SiliconGateStatus::HardwareBlocked,
        note: "[hardware-blocked] requires physical USB-JTAG cable attached to target FPGA board",
    },
];
