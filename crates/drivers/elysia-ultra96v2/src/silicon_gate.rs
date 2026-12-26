//! Honest `[hardware-blocked]` silicon bring-up matrix for Avnet Ultra96-V2
//! (`Zynq UltraScale+ MPSoC ZU3EG`, `aarch64`).

/// Status of a physical Ultra96-V2 bring-up verification gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiliconStatus {
    /// Cannot execute in host/CI because no physical Ultra96-V2 board is attached.
    HardwareBlocked,
}

/// One row of the Ultra96-V2 physical silicon bring-up matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiliconGate {
    /// Short identifier for the bring-up gate.
    pub id: &'static str,
    /// Current status (honestly [`SiliconStatus::HardwareBlocked`] without silicon).
    pub status: SiliconStatus,
    /// Exact hardware prerequisite required to execute this gate.
    pub prerequisite: &'static str,
}

/// Complete list of six physical Ultra96-V2 silicon gates.
pub const ULTRA96V2_SILICON_GATES: [SiliconGate; 6] = [
    SiliconGate {
        id: "zu3eg-lpddr4-boot",
        status: SiliconStatus::HardwareBlocked,
        prerequisite: "Physical Avnet Ultra96-V2 (ZU3EG) with SD/JTAG boot image",
    },
    SiliconGate {
        id: "cdns-uart-console",
        status: SiliconStatus::HardwareBlocked,
        prerequisite: "Ultra96-V2 + JTAG/USB-UART pod on UART0/UART1 (0xFF00_0000/0xFF01_0000)",
    },
    SiliconGate {
        id: "gic400-irq-routing",
        status: SiliconStatus::HardwareBlocked,
        prerequisite: "Live Cortex-A53 GIC-400 interrupt delivery on ZU3EG silicon",
    },
    SiliconGate {
        id: "csu-pcap-full-load",
        status: SiliconStatus::HardwareBlocked,
        prerequisite: "Signed full ZU3EG bitstream loaded over live CSU/PCAP (0xFFCA_3000)",
    },
    SiliconGate {
        id: "dfx-partial-reconfig",
        status: SiliconStatus::HardwareBlocked,
        prerequisite: "Static/PR partition bitstream pair with live bridge decoupler on ZU3EG",
    },
    SiliconGate {
        id: "acp-axi-dma-loopback",
        status: SiliconStatus::HardwareBlocked,
        prerequisite: "PL AXI-DMA loopback bitstream verifying hardware ACP coherency",
    },
];

/// Returns the number of Ultra96-V2 silicon gates currently `[hardware-blocked]`.
#[inline]
#[must_use]
pub const fn blocked_gate_count() -> usize {
    ULTRA96V2_SILICON_GATES.len()
}
