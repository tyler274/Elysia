//! Clean-room pure-safe `#![no_std]` NVIDIA UABI contracts for Elysia.
//!
//! Covers devfs/procfs nodes, ioctl command envelope/bounds validation, and
//! monotonic Vulkan/CUDA/DLSS capability negotiation without any proprietary
//! headers or `unsafe` code:
//! - [`dev_nodes`]: `/dev/nvidiactl`, `/dev/nvidia0..N`, `/dev/nvidia-uvm`,
//!   `/dev/nvidia-modeset`, and `/proc/driver/nvidia/*`.
//! - [`ioctl_abi`]: `_IOC` encoding/decoding and strict per-node envelope checks.
//! - [`capabilities`]: Vulkan/CUDA/DLSS capability negotiation FSM and
//!   lock-free [`capabilities::AtomicCapPhase`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod capabilities;
pub mod dev_nodes;
pub mod ioctl_abi;
pub mod prime_uabi;

#[cfg(kani)]
mod kani_prime_uabi;
#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
