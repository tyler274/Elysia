// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe Linux 7.4 `io_uring` DMA-BUF NVMe zero-copy, synchronous
//! ring-close cancellation, and `vsock` RX buffer-hint models.

pub mod dmabuf_nvme;
#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
pub mod ring_close;
pub mod vsock_hint;

pub use dmabuf_nvme::{
    DmaBufP2pError, IommuAperture, NvmeP2pPlan, P2pSegment, validate_nvme_p2p_sg,
};
pub use ring_close::{CloseError, ClosePhase, SyncCloseRing};
pub use vsock_hint::{VsockHintError, VsockRxHintController};
