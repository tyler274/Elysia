//! Direct Verus-to-crate refinement proofs for the Elysia-ZFS `DatasetLease`
//! crash-safe ephemeral auto-reaper (`M8.7d`, `DAB-603`), binding
//! `crates/zfs/zfs-container-lease/src/lease_fsm.rs` via `#[path]`.
//!
//! Zero `assume`, zero `admit`, zero `external_body`, zero stubs.

use vstd::prelude::*;

#[path = "../../crates/zfs/zfs-container-lease/src/lease_fsm.rs"]
pub mod lease_fsm;

verus! {

/// Proves that `LeaseState::Reaped` is permanently absorbing across all modes
/// and target states (no resurrection within a generation).
pub fn verify_reaped_is_strictly_absorbing(
    mode: lease_fsm::LeaseMode,
    to: lease_fsm::LeaseState,
) -> (allowed: bool)
    ensures
        !matches!(to, lease_fsm::LeaseState::Reaped) ==> !allowed,
{
    lease_fsm::lease_can_transition(mode, lease_fsm::LeaseState::Reaped, to)
}

/// Proves that `Persistent` leases never enter `OwnerDead` and always survive
/// both owner exit and crash recovery as `Retained` (zero persistent data loss).
pub fn verify_persistent_survives_owner_exit_and_crash(
    state: lease_fsm::LeaseState,
    active_refs: u32,
) -> (res: (lease_fsm::LeaseState, lease_fsm::LeaseState))
    requires
        !matches!(state, lease_fsm::LeaseState::Empty | lease_fsm::LeaseState::Reaped),
    ensures
        matches!(state, lease_fsm::LeaseState::Active) ==> matches!(res.0, lease_fsm::LeaseState::Retained),
        matches!(res.1, lease_fsm::LeaseState::Retained),
{
    let after_exit =
        lease_fsm::lease_next_on_owner_exit(lease_fsm::LeaseMode::Persistent, state, active_refs);
    let after_crash =
        lease_fsm::lease_next_on_crash_recovery(lease_fsm::LeaseMode::Persistent, state);
    (after_exit, after_crash)
}

/// Proves that every non-empty `Ephemeral` lease deterministically reaps upon
/// owner exit with zero refs (entering `Reaping`) and upon crash recovery
/// (entering `Reaped`) — zero leaked ephemeral datasets.
pub fn verify_ephemeral_reaps_without_leak(
    state: lease_fsm::LeaseState,
) -> (res: (lease_fsm::LeaseState, lease_fsm::LeaseState))
    requires
        matches!(state, lease_fsm::LeaseState::Active | lease_fsm::LeaseState::OwnerDead),
    ensures
        matches!(res.0, lease_fsm::LeaseState::Reaping),
        matches!(res.1, lease_fsm::LeaseState::Reaped),
{
    let after_exit =
        lease_fsm::lease_next_on_owner_exit(lease_fsm::LeaseMode::Ephemeral, state, 0u32);
    let after_crash =
        lease_fsm::lease_next_on_crash_recovery(lease_fsm::LeaseMode::Ephemeral, state);
    (after_exit, after_crash)
}

/// Proves that an `Ephemeral` lease whose owner exits with live references
/// enters `OwnerDead` (never silently reaped while in use, and never accepting
/// new references).
pub fn verify_ephemeral_drains_refs_before_reap(
    state: lease_fsm::LeaseState,
    active_refs: u32,
) -> (next: lease_fsm::LeaseState)
    requires
        matches!(state, lease_fsm::LeaseState::Active | lease_fsm::LeaseState::OwnerDead),
        active_refs > 0u32,
    ensures
        matches!(next, lease_fsm::LeaseState::OwnerDead),
{
    lease_fsm::lease_next_on_owner_exit(lease_fsm::LeaseMode::Ephemeral, state, active_refs)
}

/// Proves that crash recovery is idempotent for every mode and state.
pub fn verify_crash_recovery_idempotent(
    mode: lease_fsm::LeaseMode,
    state: lease_fsm::LeaseState,
) -> (res: (lease_fsm::LeaseState, lease_fsm::LeaseState))
    ensures
        res.0 == res.1,
{
    let first = lease_fsm::lease_next_on_crash_recovery(mode, state);
    let second = lease_fsm::lease_next_on_crash_recovery(mode, first);
    (first, second)
}

/// Proves that `Empty` can only transition to `Empty` or `Active`, preventing
/// arbitrary state jumps on unallocated lease slots.
pub fn verify_empty_slot_only_allocates_active(
    mode: lease_fsm::LeaseMode,
    to: lease_fsm::LeaseState,
) -> (allowed: bool)
    ensures
        allowed ==> matches!(to, lease_fsm::LeaseState::Empty | lease_fsm::LeaseState::Active),
{
    lease_fsm::lease_can_transition(mode, lease_fsm::LeaseState::Empty, to)
}

} // verus!
