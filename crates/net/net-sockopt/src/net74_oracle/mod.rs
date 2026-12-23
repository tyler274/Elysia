//! Pure-safe `#![no_std]` oracle for Linux 7.4 sparse ELF coredumps,
//! `SO_PASSPIDFD_THREAD` thread-scoped pidfds, TCP ROCCET congestion/pacing,
//! and netfilter per-table `memcg` byte accounting (`DAB-542`).

pub mod coredump;
pub mod nf_memcg;
pub mod pidfd_thread;
pub mod tcp_roccet;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use coredump::{CoreError, CoreSegment, plan_sparse_segments, verify_sparse_layout};
pub use nf_memcg::{MemcgBudget, MemcgError};
pub use pidfd_thread::{PidfdCred, PidfdError, PidfdState, ThreadPidfd};
pub use tcp_roccet::{RoCcetConfig, RoCcetError, RoCcetState};
