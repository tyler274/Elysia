# elysia-fpga-mgr

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) FPGA Manager and Partial
Reconfiguration (PR/DFX) contract crate for Elysia (`MIT OR Apache-2.0`).

Zero external runtime dependencies (`loom` is dev-only under `cfg(loom)`).

## Modules

- **`crypto`:** clean-room FIPS 180-4 SHA-512 / SHA-384, constant-time slice
  equality, and RFC 8032 Ed25519 signature verification (radix-2^51 field
  arithmetic with strict canonical `S < L` and encoding checks).
- **`envelope`:** fixed-size 176-byte `ELYSFPGA` signed bitstream envelope
  parser and verifier binding magic, schema version, flags, region ID,
  monotonic anti-rollback epoch, payload length (up to 64 MiB), TPM2 PCR
  index (`0..=23`), SHA-384 payload digest, and Ed25519 trust-anchor signature,
  plus deterministic `sha384(pcr || payload_sha384)` PCR extend helper.
- **`manager`:** FPGA Manager and PR/DFX bridge decoupler state machine
  requiring IOMMU-isolated, DMA-quiesced, IOTLB-invalidated PR regions and
  decoupled bridges before `WriteInit`, fail-closed bridge retention on error,
  and lock-free single-word `AtomicFpgaSlotState` preventing concurrent PR
  entry races.

## Verification

- `#![cfg_attr(not(any(test, loom)), no_std)]`, `#![forbid(unsafe_code)]`,
  `#![warn(missing_docs)]`.
- Host unit tests covering FIPS 180-4 SHA-384/SHA-512 vectors, RFC 8032
  Ed25519 vectors, envelope tamper/rollback/PCR rejections, PR/DFX bridge
  decoupler safety, and IOMMU region isolation.
- Zero-`kani::assume` Kani harnesses (`src/kani_proofs.rs`), Loom DPOR tests
  (`src/loom_tests.rs`), Miri Tree Borrows strict-provenance leak-ON checks,
  and standalone Verus SMT invariants (`formal/verus/w83e_fpga_mgr.rs`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
