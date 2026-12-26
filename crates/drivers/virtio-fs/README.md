# elysia-virtio-fs

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) core for `virtio-fs` in Elysia L1/L2 guests.

## Contents

- Split virtqueue descriptor and ring index validator (`SplitVirtqueue`, `VirtqDesc`) with power-of-two sizing, wrapping `u16` pending-count bounds, chain-cycle limits, and checked GPA span validation.
- Clean-room FUSE request/response header codecs (`FuseInHeader`, `FuseOutHeader`), opcodes, and `FsTag` validation (`<= 36` bytes, rejecting NUL, control bytes, and path separators).
- Single-word lock-free `AtomicQueueLatch` with absorbing fault state and monotonic epoch tracking (`#[cfg(all(test, loom))]` DPOR tested).

## Status

- `[hardware-blocked]` Live PCI/MMIO transport binding against an external `virtiofsd` host daemon requires a full L1/L2 QEMU virtio-fs runtime fixture.
- Formal verification: standalone Verus model `formal/verus/w89a0_l1_virtio_kvm.rs`, Kani harnesses (zero `kani::assume`), Loom DPOR, and Miri Tree Borrows.
