//! Pure-safe `#![no_std]` delegated Elysia-ZFS container storage driver and
//! crash-safe `DatasetLease` ephemeral auto-reaper (`M8.7c` / `M8.7d`,
//! `DAB-602`, `DAB-603`).
//!
//! Provides:
//! - [`delegation`]: UID-scoped `DelegatedDatasetGrant`, checked `DatasetQuota`,
//!   strict relative dataset path validation, and SHA-256 hex digest checks.
//! - [`storage`]: fixed-capacity `ZfsContainerStore` modeling content-addressed
//!   immutable base layers, snapshot-before-clone CoW container rootfs entries,
//!   clone reference accounting, and fail-closed `LayerInUse` protection.
//! - [`lease_fsm`]: pure, Verus-verified `DatasetLease` state-machine transitions
//!   enforcing ephemeral auto-reap on owner exit/crash, persistent retention, and
//!   strictly terminal `Reaped` state against ABA resurrection.
//! - [`lease`]: bounded `DatasetLeaseTable` reaper plus lock-free `AtomicLeaseSlot`
//!   verified under Loom DPOR.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod delegation;
pub mod lease;
pub mod lease_fsm;
pub mod storage;

#[cfg(kani)]
mod kani_proofs;

#[cfg(loom)]
mod loom_tests;

pub use delegation::{
    DatasetQuota, DelegatedDatasetGrant, MAX_DATASET_PATH_LEN, PERM_ALL, PERM_CLONE, PERM_CREATE,
    PERM_DESTROY, PERM_MOUNT, PERM_QUOTA, PERM_ROLLBACK, PERM_SNAPSHOT, validate_dataset_rel_path,
    validate_sha256_digest,
};
pub use lease::{
    AtomicLeaseSlot, DatasetLeaseTable, LEASE_REVOKED_BIT, LeaseEntry, LeaseEpochGuard, LeaseId,
    LeaseOwner, MAX_LEASE_EPOCH, check_lease_epoch_word,
};
pub use lease_fsm::{
    LeaseError, LeaseMode, LeaseState, lease_can_transition, lease_next_on_crash_recovery,
    lease_next_on_owner_exit,
};
pub use storage::{LayerEntry, RootfsClone, ZfsContainerStore};
