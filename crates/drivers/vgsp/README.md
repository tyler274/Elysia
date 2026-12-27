# elysia-vgsp

Clean-room, pure-Rust, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`,
`#![warn(missing_docs)]` virtual GSP (`vGSP`) GPU sharing core for Elysia
(`DAB-1830`, Milestone M40.1). Licensed `MIT OR Apache-2.0` with zero GPL-2.0
code, vendor headers, or external runtime dependencies.

## Modules

- `rpc`: Bounds-checked GSP-RM RPC frame header validation, encoding, and
  adversarial-payload-safe decoding (`VGSP_RPC_MAGIC`, `RPC_HEADER_BYTES = 24`,
  `MAX_RPC_PAYLOAD_BYTES = 65_536`).
- `allowlist`: Strict default-deny RPC command allowlist permitting only
  tenant-scoped RM operations and rejecting VBIOS, I2C/DDC, PMU/clock/voltage,
  ECC/fuse, arbitrary physical DMA/sysmem, and unknown opcodes.
- `handle_table`: Disjoint per-tenant virtual-to-physical RM object handle
  table (`Client`, `Device`, `Subdevice`, `Channel`, `CtxShare`) enforcing
  global physical handle uniqueness and fail-closed cross-tenant rejection.
- `scheduler`: Hardware channel and Time Slice Group (TSG) fair scheduler with
  bounded timeslices (`100..=20_000 us`), per-tenant quota accounting, and
  preemptive hang-reset/teardown cleanup.
- `latch`: Single-word lock-free `AtomicVgspLatch` tracking device epoch,
  active tenant count, and an absorbing fault bit (`#[cfg(all(test, loom))]`).

## Hardware Status

No dedicated test NVIDIA GSP / RTX 4090 GPU is attached to CI; live GSP-RM
mailbox submission and physical GPU preemption timing remain
`[hardware-blocked: DAB-638]`.
