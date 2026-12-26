# elysia-virtio-vsock

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) core for `virtio-vsock` host/guest stream transport in Elysia L1/L2 guests.

## Contents

- 44-byte little-endian `VsockHdr` encoder/decoder with opcode, stream-type, length, and CID validation.
- Wrapping `u32` credit-based flow control tracker (`VsockCreditState`) enforcing peer free-space caps and rejecting over-credited sends.
- Split-ring index validator (`VsockRing`) enforcing power-of-two sizing and wrapping `avail`/`used` bounds.
- Single-word lock-free `AtomicVsockLatch` with absorbing fault state and monotonic epoch tracking (`#[cfg(all(test, loom))]` DPOR tested).

## Status

- `[hardware-blocked]` Live PCI/MMIO transport binding against host `vhost-vsock` requires a full L1/L2 QEMU runtime fixture.
- Formal verification: standalone Verus model `formal/verus/w89a0_l1_virtio_kvm.rs`, Kani harnesses (zero `kani::assume`), Loom DPOR, and Miri Tree Borrows.
