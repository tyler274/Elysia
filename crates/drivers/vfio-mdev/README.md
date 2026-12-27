# elysia-vfio-mdev

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` VFIO mediated device (`mdev`) core for Elysia (`DAB-1832`, `M40.3`).

## Modules

- `lifecycle`: `mdev` bus and UUID lifecycle state machine (`Created`, `Attached`, `Faulted`, `Destroyed`) enforcing exclusive single-VM binding and fail-closed double-attach, dangling-detach, and destroy-while-attached rejection.
- `pci_cfg`: Virtual PCIe Type-0 configuration space (read-only IDs/class/capability pointer, BAR power-of-two sizing probe, Command/BusMaster gating) and bounded MSI-X vector table/PBA virtualization (`<= 64` vectors).
- `policy`: Multi-tenant vGPU attachment policy honoring the M28.6 fail-closed host-storage denylist (`144d:a80a`, `144d:a80c`, PCI class `0x01`, `rpool`, host-boot backing) and gating RTX 4090 (`10de:2684` + `10de:22ba`) behind opt-in mediated mode with FLR-gated host restore tracking.
- `latch`: Lock-free absorbing `AtomicMdevLatch` (`#[cfg(all(test, loom))]`-aware).

Zero GPL-2.0 source code from Linux `vfio`/`mdev` or `open-iov` is included. All physical RTX 4090 mediated passthrough tests remain `[hardware-blocked]` (`DAB-638`).
