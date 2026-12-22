# dmabuf-nvme

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` Linux `v7.4` `io_uring`
`dma-buf` <-> `nvme-pci` P2P DMA state machine, PCIe ACS / `AMD-Vi` quarantine
policy, and sandboxed container GPU CDI / VRAM / `SCM_RIGHTS` P2P scoping for
Elysia.

## Modules

- `acs_iommu`: PCIe ACS and `AMD-Vi` isolation / quarantine policy checks.
- `container_scope`: container GPU CDI, VRAM, and `SCM_RIGHTS` P2P scoping.
- `dispatch`: `io_uring` P2P submission and completion dispatch logic.
- `p2p_fsm`: peer-to-peer DMA lifecycle state machine.
- `uapi`: Linux `v7.4` `io_uring`, `dma-buf-io`, and `nvme-pci` layout types.

## Verification

Includes unit tests, Loom concurrency tests (`cfg(loom)`), and bounded Kani
harnesses (`cfg(kani)`).

## License

Licensed under `MIT OR Apache-2.0`.
