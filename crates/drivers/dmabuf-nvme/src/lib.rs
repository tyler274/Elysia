//! Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` Linux `v7.4` `io_uring`
//! `dma-buf` <-> `nvme-pci` P2P DMA state machine, PCIe ACS / `AMD-Vi`
//! quarantine policy, and sandboxed container GPU CDI / VRAM / `SCM_RIGHTS`
//! P2P scoping for Elysia.
//!
//! Aligned with Linux `v7.4` (`include/uapi/linux/io_uring.h`,
//! `include/linux/blk_types.h`, `include/linux/dma-buf-io.h`,
//! `drivers/nvme/host/pci-dmabuf.{h,c}`, and `include/uapi/linux/pci_regs.h`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod acs_iommu;
pub mod container_scope;
pub mod directstorage;
pub mod dispatch;
pub mod gds_llm;
pub mod hw_safeguards;
pub mod p2p_fsm;
pub mod uapi;
#[allow(missing_docs)]
pub mod uring74;
pub mod zfs_bridge;

#[cfg(all(test, loom))]
mod loom_gds_llm;
#[cfg(all(test, loom))]
mod loom_hw_safeguards;
#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(kani)]
mod kani_gds_llm;
#[cfg(kani)]
mod kani_hw_safeguards;
#[cfg(kani)]
mod kani_proofs;
