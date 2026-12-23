//! Pure-safe `#![no_std]` formal verification models for VTL0/VTL1 NPT
//! frame-disjointness, monotonic `W^X` sealing (`DAB-289`), and AMD Zen 5 GMET
//! 2 MiB hugepage HVCI state transitions (`DAB-282`).

pub mod gmet_2m;
pub mod npt_disjoint;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use gmet_2m::{
    ExecPriv, GmetError, GmetHugepage2M, GmetSubpagePerm, HugepageState, NPT_2M_SIZE, NPT_4K_SIZE,
    check_gmet_fetch,
};
pub use npt_disjoint::{
    AccessKind, FrameOwner, NptError, NptFrameTable, NptPerm, VtlId, WxSealLatch,
};
