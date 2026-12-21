//! Pure, Verus-verified `DatasetLease` state-machine transitions (`M8.7d`, `DAB-603`).
//!
//! Guarantees three safety properties:
//! 1. **Ephemeral auto-reap (zero leak)**: once an `Ephemeral` lease's owner exits
//!    with no remaining references, or upon crash recovery, the lease transitions
//!    monotonically toward [`LeaseState::Reaped`].
//! 2. **Persistent survival (zero data loss)**: a `Persistent` lease survives both
//!    owner exit and crash recovery by transitioning to [`LeaseState::Retained`]
//!    and is never auto-reaped.
//! 3. **Terminal finality (no resurrection)**: [`LeaseState::Reaped`] is an
//!    absorbing state; no transition leaves `Reaped` without incrementing the
//!    lease slot's generation counter.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Unified error type returned by `zfs-container-lease` validators and state machines.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// Caller lacks delegation ownership or required permission bits.
    PermissionDenied,
    /// Relative container dataset path failed strict validation.
    InvalidPath,
    /// Image layer SHA-256 digest failed strict validation.
    InvalidDigest,
    /// Quota ceiling or release request is invalid or would overflow.
    InvalidQuota,
    /// Operation would exceed the delegated dataset quota ceiling.
    QuotaExceeded,
    /// Layer or rootfs slot table is full.
    CapacityExceeded,
    /// Layer with the same `(owner_uid, digest_id)` already exists.
    LayerAlreadyExists,
    /// Referenced layer does not exist or belongs to another UID.
    LayerNotFound,
    /// Base layer must be snapshotted read-only before cloning a rootfs.
    LayerNotSnapshotted,
    /// Base layer or lease still has active clone/reference dependencies.
    LayerInUse,
    /// Lease slot index is out of range.
    InvalidSlot,
    /// Lease generation does not match the live slot (stale handle / ABA guard).
    StaleGeneration,
    /// Lease is not in an active state accepting references.
    LeaseNotActive,
    /// Crash/owner-death auto-reaper refused to reap a `Persistent` lease.
    CannotReapPersistent,
    /// Lease has already been reaped or destroyed.
    AlreadyDestroyed,
    /// Requested state transition violates the monotonic lease FSM.
    InvalidTransition,
}

/// Lifetime policy for an Elysia-ZFS container `DatasetLease`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LeaseMode {
    /// Automatically reaped upon owner exit (with zero refs) or crash recovery.
    Ephemeral = 0,
    /// Survives owner exit and crash recovery; requires explicit destroy.
    Persistent = 1,
}

impl LeaseMode {
    /// Decodes a 1-bit wire encoding into a [`LeaseMode`].
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Ephemeral),
            1 => Some(Self::Persistent),
            _ => None,
        }
    }
}

/// Lifecycle state of an Elysia-ZFS container `DatasetLease`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LeaseState {
    /// Unallocated slot.
    Empty = 0,
    /// Live dataset actively leased to an owner.
    Active = 1,
    /// Owner exited while references remain; awaiting final release before reap.
    OwnerDead = 2,
    /// Explicit destroy requested; waiting for active refs/clones to drain.
    Closing = 3,
    /// Currently being destroyed by the reaper (no new refs permitted).
    Reaping = 4,
    /// Permanently destroyed; terminal absorbing state for this generation.
    Reaped = 5,
    /// `Persistent` lease preserved after owner exit or crash recovery.
    Retained = 6,
}

impl LeaseState {
    /// Decodes a 4-bit wire encoding into a [`LeaseState`].
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Empty),
            1 => Some(Self::Active),
            2 => Some(Self::OwnerDead),
            3 => Some(Self::Closing),
            4 => Some(Self::Reaping),
            5 => Some(Self::Reaped),
            6 => Some(Self::Retained),
            _ => None,
        }
    }

    /// Returns `true` if the lease accepts new clone/handle references.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn accepts_refs(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Returns `true` if the state is permanently terminal for its generation.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Reaped)
    }
}

/// Checks whether a state transition `from -> to` is permitted for `mode`.
///
/// Enforces:
/// - `Reaped` is strictly absorbing (no outgoing transition to any other state).
/// - `Empty` can only transition to `Active`.
/// - `Persistent` leases cannot enter `OwnerDead` (they transition to `Retained`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        (matches!(from, LeaseState::Reaped) && !matches!(to, LeaseState::Reaped)) ==> !ret,
        (matches!(mode, LeaseMode::Persistent) && matches!(to, LeaseState::OwnerDead)) ==> !ret,
        (matches!(from, LeaseState::Empty) && !matches!(to, LeaseState::Empty) && !matches!(to, LeaseState::Active)) ==> !ret,
))]
#[must_use]
pub const fn lease_can_transition(mode: LeaseMode, from: LeaseState, to: LeaseState) -> bool {
    if matches!(from, LeaseState::Reaped) {
        return matches!(to, LeaseState::Reaped);
    }
    if matches!(from, LeaseState::Empty) {
        return matches!(to, LeaseState::Empty | LeaseState::Active);
    }
    if matches!(mode, LeaseMode::Persistent) && matches!(to, LeaseState::OwnerDead) {
        return false;
    }
    match (from, to) {
        (LeaseState::Active, LeaseState::Active)
        | (LeaseState::Active, LeaseState::Closing)
        | (LeaseState::Active, LeaseState::Reaping)
        | (LeaseState::Active, LeaseState::Reaped)
        | (LeaseState::Active, LeaseState::Retained)
        | (LeaseState::OwnerDead, LeaseState::OwnerDead)
        | (LeaseState::OwnerDead, LeaseState::Closing)
        | (LeaseState::OwnerDead, LeaseState::Reaping)
        | (LeaseState::OwnerDead, LeaseState::Reaped)
        | (LeaseState::Closing, LeaseState::Closing)
        | (LeaseState::Closing, LeaseState::Reaping)
        | (LeaseState::Closing, LeaseState::Reaped)
        | (LeaseState::Reaping, LeaseState::Reaping)
        | (LeaseState::Reaping, LeaseState::Reaped)
        | (LeaseState::Retained, LeaseState::Retained)
        | (LeaseState::Retained, LeaseState::Active)
        | (LeaseState::Retained, LeaseState::Closing)
        | (LeaseState::Retained, LeaseState::Reaping)
        | (LeaseState::Retained, LeaseState::Reaped) => true,
        (LeaseState::Active, LeaseState::OwnerDead) => matches!(mode, LeaseMode::Ephemeral),
        _ => false,
    }
}

/// Computes the next [`LeaseState`] when a lease owner exits cleanly or via `pidfd`.
///
/// - `Ephemeral` leases enter `Reaping` immediately if `active_refs == 0`, else
///   `OwnerDead` (preventing new refs and reaping once the final ref drops).
/// - `Persistent` leases transition to `Retained` and are never auto-reaped.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        matches!(state, LeaseState::Reaped) ==> matches!(ret, LeaseState::Reaped),
        matches!(state, LeaseState::Empty) ==> matches!(ret, LeaseState::Empty),
        (matches!(mode, LeaseMode::Persistent) && matches!(state, LeaseState::Active))
            ==> matches!(ret, LeaseState::Retained),
        (matches!(mode, LeaseMode::Ephemeral)
            && matches!(state, LeaseState::Active | LeaseState::OwnerDead)
            && active_refs == 0u32)
            ==> matches!(ret, LeaseState::Reaping),
        (matches!(mode, LeaseMode::Ephemeral)
            && matches!(state, LeaseState::Active | LeaseState::OwnerDead)
            && active_refs > 0u32)
            ==> matches!(ret, LeaseState::OwnerDead),
))]
#[must_use]
pub const fn lease_next_on_owner_exit(
    mode: LeaseMode,
    state: LeaseState,
    active_refs: u32,
) -> LeaseState {
    match state {
        LeaseState::Empty => LeaseState::Empty,
        LeaseState::Reaped => LeaseState::Reaped,
        LeaseState::Reaping => LeaseState::Reaping,
        LeaseState::Closing => {
            if active_refs == 0 {
                LeaseState::Reaping
            } else {
                LeaseState::Closing
            }
        }
        LeaseState::Retained => LeaseState::Retained,
        LeaseState::Active | LeaseState::OwnerDead => match mode {
            LeaseMode::Persistent => LeaseState::Retained,
            LeaseMode::Ephemeral => {
                if active_refs == 0 {
                    LeaseState::Reaping
                } else {
                    LeaseState::OwnerDead
                }
            }
        },
    }
}

/// Computes the next [`LeaseState`] during crash recovery after an unclean reboot.
///
/// Crash recovery invalidates all live userspace holders:
/// - Every non-empty `Ephemeral` lease deterministically becomes [`LeaseState::Reaped`]
///   (zero leaked ephemeral datasets).
/// - Every non-empty, non-reaped `Persistent` lease becomes [`LeaseState::Retained`]
///   (zero lost persistent volumes).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        matches!(state, LeaseState::Empty) ==> matches!(ret, LeaseState::Empty),
        matches!(state, LeaseState::Reaped) ==> matches!(ret, LeaseState::Reaped),
        (matches!(mode, LeaseMode::Ephemeral) && !matches!(state, LeaseState::Empty))
            ==> matches!(ret, LeaseState::Reaped),
        (matches!(mode, LeaseMode::Persistent)
            && !matches!(state, LeaseState::Empty | LeaseState::Reaped))
            ==> matches!(ret, LeaseState::Retained),
))]
#[must_use]
pub const fn lease_next_on_crash_recovery(mode: LeaseMode, state: LeaseState) -> LeaseState {
    match state {
        LeaseState::Empty => LeaseState::Empty,
        LeaseState::Reaped => LeaseState::Reaped,
        LeaseState::Active
        | LeaseState::OwnerDead
        | LeaseState::Closing
        | LeaseState::Reaping
        | LeaseState::Retained => match mode {
            LeaseMode::Ephemeral => LeaseState::Reaped,
            LeaseMode::Persistent => LeaseState::Retained,
        },
    }
}
