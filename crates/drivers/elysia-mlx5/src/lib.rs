//! Pure-safe `#![no_std]` `mlx5`-class RDMA hardware contracts for Elysia.
//!
//! - [`cmd`]: bounded firmware command queue and token-matched completions.
//! - [`wqe_cqe`]: `WqeCtrlSeg`/`WqeDataSeg` wire encoding and `WqeRing`/`CqRing`.
//! - [`doorbell`]: Zen 5 `MOVDIRI`/`MOVDIR64B` BlueFlame doorbell contract.
//! - [`gpudirect`]: GPUDirect RDMA `dma-buf` + AMD-Vi revoke-before-free contract.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cmd;
pub mod doorbell;
pub mod gpudirect;
pub mod wqe_cqe;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
