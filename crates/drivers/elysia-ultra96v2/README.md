# elysia-ultra96v2

Pure-safe, `#![no_std]`, `#![forbid(unsafe_code)]` board support package (BSP)
for the Avnet Ultra96-V2 (`Zynq UltraScale+ MPSoC ZU3EG`, `aarch64`), clean-room
licensed under `MIT OR Apache-2.0`.

## Modules

- `board`: ZU3EG physical memory map constants and FDT board descriptor parser
  composing directly with `elysia-fw-tables::fdt`. Validates board compatible
  strings, CPU count (`1..=4`), LPDDR4 bounds, reserved-memory non-overlap with
  CSU/PCAP, and peripheral nodes (`uart`, `gic-400`, `pcap-fpga`).
- `pcap`: UG1085 CSU/PCAP FPGA bitstream loader state machine with decoupler
  gating, overflow-free DMA bounds and alignment checks, monotonic anti-rollback
  verification, bounded polling timeouts, `0xFFFF_FFFF` MMIO poison detection, and
  a deterministic `MockCsuPcap` register-trace harness.
- `axi_dma`: Coherent AXI-DMA / ACP 64-byte descriptor encoding and bounded
  power-of-two ring invariants paired with a single-word lock-free epoch-tagged
  `AtomicRingFence` enforcing revoke-before-free across partial reconfiguration
  and device resets.
- `silicon_gate`: Honest `[hardware-blocked]` status table enumerating the six
  physical Ultra96-V2 silicon bring-up checks not yet executable without hardware.

## Verification

- Host unit tests covering FDT validation, mock CSU/PCAP full and partial loads,
  timeout/poison fault handling, AXI-DMA coherency rules, and ring lifecycle.
- Kani zero-`kani::assume` proofs for DMA bounds, PCAP decoupler gating,
  descriptor wire roundtrips, and `AtomicRingFence` packing.
- Loom DPOR concurrency models for `AtomicRingFence` revoke-vs-submit and
  drain-before-reclaim.
- Miri Tree Borrows + strict provenance checks (leak detection enabled).
- Standalone Verus invariants in `formal/verus/w83f_ultra96v2_bsp.rs`.

## Hardware Status

No physical Avnet Ultra96-V2 board is attached to the CI/host environment. All
register sequences and ring invariants are verified deterministically via
`MockCsuPcap` and formal tools; live silicon boot, UART, GIC-400, PCAP, DFX/PR,
and ACP coherency checks remain honestly marked `[hardware-blocked]`.
