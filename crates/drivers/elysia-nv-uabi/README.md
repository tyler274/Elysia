# elysia-nv-uabi

Clean-room pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) user-space ABI
contracts for NVIDIA character devices, `/proc/driver/nvidia/*`, ioctl command
envelopes, and Vulkan/CUDA/DLSS capability negotiation (`MIT OR Apache-2.0`).

Zero proprietary NVIDIA headers are referenced or included.

## Modules

- **`dev_nodes`:** `/dev/nvidiactl`, `/dev/nvidia0..N`, `/dev/nvidia-uvm`,
  `/dev/nvidia-uvm-tools`, `/dev/nvidia-modeset`, and `/proc/driver/nvidia/*`
  path parsing, permission checks, and bounded GPU node registration.
- **`ioctl_abi`:** generic Linux `_IOC` encoding/decoding, per-node magic
  enforcement, payload size matching, and maximum-length bounds checking.
- **`capabilities`:** monotonic Vulkan/CUDA/DLSS capability negotiation FSM
  with unknown-bit rejection, hardware-generation gating (e.g. `DLSS_MULTI_FRAME_GEN`
  and `CUDA_FP4_TENSOR` require `Blackwell`), and lock-free `AtomicCapPhase`.

## Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Host unit tests (`cargo test -p elysia-nv-uabi --target x86_64-unknown-linux-gnu`),
  Miri Tree Borrows with strict provenance and leak detection enabled, Loom
  DPOR (`#[cfg(all(test, loom))]`), zero-`kani::assume` Kani harnesses, and
  unbounded Verus SMT invariants in `formal/verus/nvidia_uabi_invariants.rs`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
