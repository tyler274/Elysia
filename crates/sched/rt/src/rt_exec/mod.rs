//! Deterministic, zero-allocation real-time async executor for Elysian Realm.
//!
//! Designed to run `#![no_std]` with `#![forbid(unsafe_code)]` and zero `alloc`
//! dependency on the real-time hot path. Best-effort asynchronous I/O (such as
//! a Tokio runtime on housekeeping cores) communicates exclusively through the
//! wait-free bounded SPSC [`TokioRtBridge`].

pub mod bridge;
pub mod cbs;
pub mod executor;
pub mod pip;
pub mod waker;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use bridge::{BridgeMessage, DEFAULT_BRIDGE_CAPACITY, TokioRtBridge};
pub use cbs::{
    CBS_BANDWIDTH_SCALE, CbsChargeOutcome, CbsError, CbsParams, CbsState, admit_total_bandwidth,
};
pub use executor::{
    DispatchCandidate, ExecError, MAX_FUTURE_BYTES, RtContext, RtExecutor, RtFuture, StepOutcome,
    TaskConfig, TaskMeta, TaskState, select_next_ready_index,
};
pub use pip::{
    AsyncPipMutex, AsyncPipMutexTable, MAX_PIP_LOCKS, PipAcquire, PipError, PipLockId,
    PipLockState, PipLockTable,
};
pub use waker::{MAX_TASKS, MAX_WAKES, RtWaker, TaskId, WakerRing};
