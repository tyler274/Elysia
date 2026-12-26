//! Pure-safe `#![no_std]` Avnet Ultra96-V2 (`Zynq UltraScale+ MPSoC ZU3EG`,
//! `aarch64`) Board Support Package for Elysia (`DAB-1433`, Milestone M24.2).
//!
//! - [`board`]: ZU3EG memory map constants and FDT board descriptor parser
//!   reusing [`elysia_fw_tables::fdt`].
//! - [`pcap`]: CSU/PCAP FPGA bitstream loader (DMA-bounded, decoupler-gated)
//!   plus deterministic [`pcap::MockCsuPcap`] harness.
//! - [`axi_dma`]: Coherent AXI-DMA / ACP descriptor encoding, bounded ring, and
//!   single-word lock-free [`axi_dma::AtomicRingFence`].
//! - [`silicon_gate`]: Honest `[hardware-blocked]` silicon bring-up matrix.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod axi_dma;
pub mod board;
pub mod pcap;
pub mod silicon_gate;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
