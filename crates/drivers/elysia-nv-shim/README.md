# elysia-nv-shim

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) NVIDIA
open-gpu-kernel-modules shim ABI and state models for Elysia (`MIT OR
Apache-2.0`).

## Modules

- **`gsp_rpc`:** Blackwell (`GB202`) and Ada (`AD102`) GSP-RM RPC 32-byte
  header framing, bounded zero-allocation command/status ring (`GspRpcRing`),
  and strict monotonic boot phase state machine (`GspBootFsm`).
- **`bar_pat`:** PCIe `BAR0`/`BAR1`/`BAR2` aperture and PAT `UC`/`WC` cache
  mode verifier rejecting `WriteCombining` MMIO, overflows, misalignment, and
  aperture overlap.
- **`firmware`:** GSP firmware ELF64 header, architecture compatibility
  (`gsp_tu10x`, `gsp_ga10x`, `gsp_gb20x`), and signature bounds validator plus
  `128 KiB`-aligned non-overlapping `Wpr2Layout` verifier.
- **`dmabuf_pool`:** Bounded zero-allocation DMA-BUF export/import handle pool
  guaranteeing refcount conservation and leak-free teardown.
- **`nv_state`, `prime`, `procfs`, `uvm`:** PCI identity, PRIME `dma-buf`
  geometry/sync validation, `/proc/driver/nvidia/*` formatters, and
  `/dev/nvidia-uvm` VA range tracking.
- **`os_interface`:** clean-room native NVIDIA `os-interface.h` shim contracts
  (`OsStatus`, `OsAllocTracker`, `OsMapIoSpaceReq`, `OsPciConfigReq`, bounded
  atomic delays, timers, and `OsAtomicSpinlock`) bridged to `linuxkpi`.

## Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Host unit tests (`cargo test -p elysia-nv-shim`), Miri strict-provenance Tree
  Borrows with leak detection enabled, and zero-`kani::assume` Kani proofs
  covering RPC ring bounds, BAR/PAT overlap and cache-mode rejection, firmware
  and WPR2 validation, and DMA-BUF refcount leak-freedom.

## License

Dual-licensed under `MIT OR Apache-2.0`.
