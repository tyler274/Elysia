//! Pure-safe `#![no_std]` `RT-M6` SEGV recovery SDK for Elysia.
//!
//! Provides:
//! - [`abi`]: pinned 64-byte `#[repr(C)]` [`FaultReport`] (`struct elysia_fault_info`)
//!   matching `include/elysia/recover.h`, `PR_ELYSIA_*` `prctl(2)` constants, and
//!   `VMA_CHECKPOINT_COW` flags.
//! - [`scope`]: opt-in fail-closed [`RecoverController`] and [`catch_segv`] /
//!   [`catch_segv_with_cow`] (`catch_unwind` model for SEGV) with bounded
//!   rate-limit windows and monotone quarantine escalation.
//! - [`cow`]: pure-safe [`CowVmaRegion`] scoped dirty-page snapshot/rollback
//!   model implementing `VMA_CHECKPOINT_COW` semantics with strict dirty-page
//!   quotas and atomic commit/rollback guarantees.
//! - [`partition_reset`]: deterministic cold partition address-space, FD, and
//!   futex reset orchestrator with monotonic generation epoch invalidation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod abi;
pub mod cow;
pub mod partition_reset;
pub mod scope;

#[cfg(kani)]
mod kani_proofs;

pub use abi::{
    ELYSIA_FAULT_ACCESS_MASK, ELYSIA_FAULT_INFO_SIZE, ELYSIA_FAULT_INFO_VERSION,
    ELYSIA_RECOVER_ARMED, ELYSIA_RECOVER_CHECKPOINT, ELYSIA_RECOVER_RESTART_COLD,
    ELYSIA_RECOVER_RESTART_WARM, ElysiaFaultPolicy, FaultAccessFlags, FaultKind, FaultReport,
    PR_ELYSIA_CHECKPOINT_COW, PR_ELYSIA_GET_FAULT_POLICY, PR_ELYSIA_SET_CHECKPOINT,
    PR_ELYSIA_SET_FAULT_POLICY, RecoverError, VMA_CHECKPOINT_ACTIVE, VMA_CHECKPOINT_COMMITTED,
    VMA_CHECKPOINT_COW,
};
pub use cow::{CowError, CowVmaRegion, RollbackStats};
pub use partition_reset::{
    ColdPartitionReset, ColdResetError, ColdResetReport, FdResetEntry, FutexBucketState,
    MAX_RESET_GENERATION, PARTITION_EPOCH_INITIAL, PartitionPhase, try_advance_epoch,
};
pub use scope::{
    FaultDisposition, RecoverController, RecoverOutcome, RecoveryBudget, catch_segv,
    catch_segv_with_cow,
};
