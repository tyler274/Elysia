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
//! - [`flight_recorder`]: kernel `FaultReport` handoff helpers, audited
//!   stack-safe trampoline contract, and lock-free `RT-M7` flight-recorder ring.
//! - [`partition_reset`]: deterministic cold partition address-space, FD, and
//!   futex reset orchestrator with monotonic generation epoch invalidation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod abi;
pub mod cow;
pub mod flight_recorder;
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
pub use flight_recorder::{
    ELYSIA_ALT_STACK_MIN_BYTES, ELYSIA_FLIGHT_RECORD_SIZE, ELYSIA_TRAMPOLINE_CONTRACT_SIZE,
    ELYSIA_TRAMPOLINE_RED_ZONE_BYTES, ELYSIA_TRAMPOLINE_SP_ALIGN, FLIGHT_DISP_DELIVER_SIGSEGV,
    FLIGHT_DISP_DELIVER_USERFAULTFD, FLIGHT_DISP_ESCALATE_FAIL_CLOSED, FLIGHT_DISP_QUARANTINED,
    FLIGHT_DISP_RESTART_COLD, FLIGHT_DISP_RESTART_WARM, FLIGHT_DISP_RESUME_CHECKPOINT,
    FlightRecord, FlightRecorder, TrampolineContract, TrampolineError, build_kernel_fault_report,
    classify_x86_page_fault, encode_disposition_code, x86_pf_error_to_access_flags,
};
pub use partition_reset::{
    ColdPartitionReset, ColdResetError, ColdResetReport, FdResetEntry, FutexBucketState,
    MAX_RESET_GENERATION, PARTITION_EPOCH_INITIAL, PartitionPhase, try_advance_epoch,
};
pub use scope::{
    FaultDisposition, RecoverController, RecoverOutcome, RecoveryBudget, catch_segv,
    catch_segv_with_cow,
};
