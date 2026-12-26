//! Pure-safe `#![no_std]` NVIDIA open-gpu-kernel-modules shim ABI and state models.
//!
//! Keeps `nvidia-uvm`, `nvidia-drm` PRIME `dma-buf`, `/proc/driver/nvidia/*`,
//! GSP-RM RPC/boot sequencing, BAR/PAT verification, firmware/WPR2 validation,
//! and `nv_state_t` LinuxKPI contracts isolated from the core unsafe TCB:
//! - [`bar_pat`]: `BAR0`/`BAR1`/`BAR2` aperture and PAT `UC`/`WC` verifier.
//! - [`dmabuf_pool`]: bounded zero-allocation DMA-BUF export/import handle pool.
//! - [`firmware`]: `gsp_tu10x`/`gsp_ga10x`/`gsp_gb20x` ELF64 and WPR2 validator.
//! - [`gsp_rpc`]: Blackwell `GB202` / Ada `AD102` GSP-RM RPC ring and boot FSM.
//! - [`hdcp_gsp`]: Typed NVIDIA GSP-RM HDCP 1.4/2.2/2.3 control RPC bridge.
//! - [`uvm`]: `/dev/nvidia-uvm` UAPI structs, ioctl numbers, and VA range state machine.
//! - [`prime`]: `nvidia-drm` PRIME `dma-buf` import/export validation and refcount lifecycle.
//! - [`procfs`]: `/proc/driver/nvidia/*` path parsing and zero-alloc text formatters.
//! - [`nv_state`]: PCI identity and `BAR0`/`BAR1` LinuxKPI window validation.
//! - [`os_interface`]: clean-room native NVIDIA `os-interface.h` shim contracts.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ad102_prime_export;
pub mod bar_pat;
pub mod dmabuf_pool;
pub mod firmware;
pub mod gsp_rpc;
pub mod hdcp_gsp;
pub mod nv_state;
pub mod os_interface;
pub mod prime;
pub mod procfs;
pub mod uvm;

#[cfg(kani)]
mod kani_ad102_export;
#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_ad102_export;
#[cfg(all(test, loom))]
mod loom_tests;
