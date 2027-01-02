//! Pure-safe `#![no_std]` Elysia DRM core library.
//!
//! Provides formally verified, zero-`unsafe` GPU memory, scheduling, locking,
//! buffer-sharing, and timeline synchronization primitives aligned with Linux
//! `v7.4` DRM UAPI:
//! - [`gem`]: GEM handle table, flink naming, `mmap` offsets, and refcounted backing lifetime.
//! - [`dma_buf`]: `dma-buf` exporter/importer, attachment tracking, `move_notify`, and naming.
//! - [`gpuvm`]: Disjoint GPU virtual address mappings with checked split and merge.
//! - [`exec`]: `drm_exec` wound-wait (`WW-mutex`) deadlock-free lock acquisition context.
//! - [`sched`]: Multi-priority GPU job scheduler with fence dependencies and monotonic TDR.
//! - [`syncobj`]: Binary and timeline `drm_syncobj` UAPI structs, `TRANSFER`, `EVENTFD`, and waits.
//! - [`kms`]: Multi-CRTC Atomic KMS state machine with hotplug, mixed scaling, and `TEST_ONLY`.
//! - [`hdcp`]: HDMI DDC / DP AUX HDCP 1.4/2.2/2.3 state machine, SRM, and `CP_IRQ` teardown.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod d3dkmt_pacing;
pub mod dma_buf;
pub mod exec;
pub mod explicit_sync;
pub mod gem;
pub mod gpuvm;
pub mod hdcp;
pub mod kms;
pub mod media_drm;
pub mod sched;
pub mod syncobj;
pub mod uapi;

#[cfg(kani)]
mod kani_proofs;

#[cfg(loom)]
mod loom_tests;
