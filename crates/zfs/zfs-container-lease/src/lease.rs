//! Bounded `DatasetLeaseTable` crash-safe ephemeral auto-reaper and lock-free
//! `AtomicLeaseSlot` verified under Loom DPOR (`M8.7d`, `DAB-603`).

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::lease_fsm::{
    LeaseError, LeaseMode, LeaseState, lease_next_on_crash_recovery, lease_next_on_owner_exit,
};

/// Maximum reference count stored inside a packed [`AtomicLeaseSlot`] word (26 bits).
pub const MAX_ATOMIC_LEASE_REFS: u32 = (1 << 26) - 1;
/// Maximum generation counter stored inside a packed [`AtomicLeaseSlot`] word (32 bits).
pub const MAX_ATOMIC_LEASE_GEN: u32 = u32::MAX;

/// Bit 63 marks a permanently revoked [`LeaseEpochGuard`] (absorbing kill-switch).
pub const LEASE_REVOKED_BIT: u64 = 1u64 << 63;
/// Maximum monotonic epoch value representable in the lower 63 bits of [`LeaseEpochGuard`].
pub const MAX_LEASE_EPOCH: u64 = (1u64 << 63) - 1;

/// Lock-free monotonic lease-epoch guard with absorbing revocation bit (`AtomicU64`).
///
/// Layout:
/// - bit `63`: absorbing `revoked` flag (`LEASE_REVOKED_BIT`)
/// - bits `[0..63)`: strictly monotonic epoch (`1..=MAX_LEASE_EPOCH`)
pub struct LeaseEpochGuard {
    state: AtomicU64,
}

impl Default for LeaseEpochGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseEpochGuard {
    /// Creates an active guard starting at epoch `1` with revocation clear.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(1),
        }
    }

    /// Returns the current 63-bit epoch value.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.state.load(Ordering::Acquire) & MAX_LEASE_EPOCH
    }

    /// Returns `true` iff the absorbing revocation bit has been latched.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        (self.state.load(Ordering::Acquire) & LEASE_REVOKED_BIT) != 0
    }

    /// Atomically advances the epoch by `1`, failing closed if revoked or exhausted.
    pub fn advance_epoch(&self) -> Result<u64, LeaseError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & LEASE_REVOKED_BIT) != 0 {
                return Err(LeaseError::AlreadyDestroyed);
            }
            let epoch = cur & MAX_LEASE_EPOCH;
            if epoch == 0 || epoch >= MAX_LEASE_EPOCH {
                return Err(LeaseError::CapacityExceeded);
            }
            let next = epoch + 1;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Permanently latches the absorbing revocation bit while preserving the epoch.
    pub fn revoke(&self) {
        let _ = self.state.fetch_or(LEASE_REVOKED_BIT, Ordering::AcqRel);
    }

    /// Validates that the guard is unrevoked and matches `expected_epoch` exactly.
    pub fn validate_lease_epoch(&self, expected_epoch: u64) -> Result<(), LeaseError> {
        if expected_epoch == 0 || expected_epoch > MAX_LEASE_EPOCH {
            return Err(LeaseError::StaleGeneration);
        }
        let raw = self.state.load(Ordering::Acquire);
        if (raw & LEASE_REVOKED_BIT) != 0 {
            return Err(LeaseError::AlreadyDestroyed);
        }
        if (raw & MAX_LEASE_EPOCH) != expected_epoch {
            return Err(LeaseError::StaleGeneration);
        }
        Ok(())
    }
}

/// Pure helper evaluating a packed [`LeaseEpochGuard`] word for formal proof alignment.
pub const fn check_lease_epoch_word(raw_state: u64, expected_epoch: u64) -> Result<(), LeaseError> {
    if expected_epoch == 0 || expected_epoch > MAX_LEASE_EPOCH {
        return Err(LeaseError::StaleGeneration);
    }
    if (raw_state & LEASE_REVOKED_BIT) != 0 {
        return Err(LeaseError::AlreadyDestroyed);
    }
    if (raw_state & MAX_LEASE_EPOCH) != expected_epoch {
        return Err(LeaseError::StaleGeneration);
    }
    Ok(())
}

/// Owner identity of a live `DatasetLease`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseOwner {
    /// Delegated unprivileged UID.
    pub uid: u32,
    /// Owning process ID.
    pub pid: u32,
    /// `pidfd` generation counter preventing PID-reuse spoofing.
    pub pidfd_gen: u32,
}

/// Generation-fenced handle identifying a `DatasetLease` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseId {
    /// Slot index within [`DatasetLeaseTable`].
    pub slot: u16,
    /// Monotonic generation counter guarding against ABA reuse.
    pub generation: u64,
}

/// Single entry inside [`DatasetLeaseTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseEntry {
    /// Generation counter incremented on every fresh allocation.
    pub generation: u64,
    /// Logical dataset/container identifier.
    pub dataset_id: u64,
    /// Owner identity.
    pub owner: LeaseOwner,
    /// Lifetime policy (`Ephemeral` or `Persistent`).
    pub mode: LeaseMode,
    /// Current lifecycle state.
    pub state: LeaseState,
    /// Number of active live handle/mount references.
    pub active_refs: u32,
    /// Whether the owner process has exited.
    pub owner_dead: bool,
}

impl LeaseEntry {
    const EMPTY: Self = Self {
        generation: 0,
        dataset_id: 0,
        owner: LeaseOwner {
            uid: 0,
            pid: 0,
            pidfd_gen: 0,
        },
        mode: LeaseMode::Ephemeral,
        state: LeaseState::Empty,
        active_refs: 0,
        owner_dead: false,
    };
}

/// Fixed-capacity, `#![no_std]`, zero-`alloc` kernel `DatasetLease` registry
/// and deterministic crash-safe ephemeral auto-reaper.
pub struct DatasetLeaseTable<const N: usize> {
    slots: [LeaseEntry; N],
    next_generation: u64,
    reaped_total: u64,
}

impl<const N: usize> Default for DatasetLeaseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DatasetLeaseTable<N> {
    /// Creates an empty lease table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [LeaseEntry::EMPTY; N],
            next_generation: 1,
            reaped_total: 0,
        }
    }

    /// Allocates a new `Active` lease with a unique monotonic generation counter.
    pub fn acquire_lease(
        &mut self,
        owner: LeaseOwner,
        dataset_id: u64,
        mode: LeaseMode,
    ) -> Result<LeaseId, LeaseError> {
        let mut free_idx: Option<usize> = None;
        let mut i = 0usize;
        while i < N {
            if matches!(self.slots[i].state, LeaseState::Empty | LeaseState::Reaped) {
                free_idx = Some(i);
                break;
            }
            i += 1;
        }
        let idx = free_idx.ok_or(LeaseError::CapacityExceeded)?;
        let slot_u16 = u16::try_from(idx).map_err(|_| LeaseError::CapacityExceeded)?;
        let generation = self.next_generation;
        self.next_generation = generation
            .checked_add(1)
            .ok_or(LeaseError::CapacityExceeded)?;
        self.slots[idx] = LeaseEntry {
            generation,
            dataset_id,
            owner,
            mode,
            state: LeaseState::Active,
            active_refs: 1,
            owner_dead: false,
        };
        Ok(LeaseId {
            slot: slot_u16,
            generation,
        })
    }

    fn live_mut(&mut self, id: LeaseId) -> Result<&mut LeaseEntry, LeaseError> {
        let entry = self
            .slots
            .get_mut(usize::from(id.slot))
            .ok_or(LeaseError::InvalidSlot)?;
        if entry.generation != id.generation {
            return Err(LeaseError::StaleGeneration);
        }
        if matches!(entry.state, LeaseState::Empty) {
            return Err(LeaseError::InvalidSlot);
        }
        Ok(entry)
    }

    /// Acquires an additional reference on an `Active` lease.
    pub fn add_ref(&mut self, id: LeaseId) -> Result<u32, LeaseError> {
        let entry = self.live_mut(id)?;
        if !entry.state.accepts_refs() {
            return Err(LeaseError::LeaseNotActive);
        }
        entry.active_refs = entry
            .active_refs
            .checked_add(1)
            .ok_or(LeaseError::CapacityExceeded)?;
        Ok(entry.active_refs)
    }

    /// Releases a reference, advancing `Ephemeral` leases with dead owners to `Reaping`.
    pub fn release_ref(&mut self, id: LeaseId) -> Result<LeaseState, LeaseError> {
        let entry = self.live_mut(id)?;
        if entry.state.is_terminal() {
            return Err(LeaseError::AlreadyDestroyed);
        }
        entry.active_refs = entry
            .active_refs
            .checked_sub(1)
            .ok_or(LeaseError::InvalidTransition)?;
        if entry.active_refs == 0 && entry.owner_dead {
            entry.state = lease_next_on_owner_exit(entry.mode, entry.state, 0);
        } else if entry.active_refs == 0 && matches!(entry.state, LeaseState::Closing) {
            entry.state = LeaseState::Reaping;
        }
        Ok(entry.state)
    }

    /// Records owner exit (`pidfd` death notification).
    pub fn notify_owner_exit(&mut self, id: LeaseId) -> Result<LeaseState, LeaseError> {
        let entry = self.live_mut(id)?;
        entry.owner_dead = true;
        entry.state = lease_next_on_owner_exit(entry.mode, entry.state, entry.active_refs);
        Ok(entry.state)
    }

    /// Requests explicit destruction of either an `Ephemeral` or `Persistent` lease.
    pub fn request_destroy(
        &mut self,
        id: LeaseId,
        caller_uid: u32,
    ) -> Result<LeaseState, LeaseError> {
        let entry = self.live_mut(id)?;
        if entry.owner.uid != caller_uid {
            return Err(LeaseError::PermissionDenied);
        }
        if entry.state.is_terminal() {
            return Err(LeaseError::AlreadyDestroyed);
        }
        if entry.active_refs == 0 {
            entry.state = LeaseState::Reaping;
        } else {
            entry.state = LeaseState::Closing;
        }
        Ok(entry.state)
    }

    /// Reaps one slot currently in [`LeaseState::Reaping`], returning its `(LeaseId, dataset_id)`.
    pub fn reap_step(&mut self) -> Option<(LeaseId, u64)> {
        let mut i = 0usize;
        while i < N {
            if matches!(self.slots[i].state, LeaseState::Reaping) {
                self.slots[i].state = LeaseState::Reaped;
                self.slots[i].active_refs = 0;
                self.reaped_total = self.reaped_total.saturating_add(1);
                let slot_u16 = i as u16;
                return Some((
                    LeaseId {
                        slot: slot_u16,
                        generation: self.slots[i].generation,
                    },
                    self.slots[i].dataset_id,
                ));
            }
            i += 1;
        }
        None
    }

    /// Drains all `Reaping` leases to terminal `Reaped`, returning the count reaped.
    pub fn reap_all(&mut self) -> usize {
        let mut count = 0usize;
        while self.reap_step().is_some() {
            count += 1;
        }
        count
    }

    /// Performs deterministic crash recovery across all slots:
    /// - Every non-empty `Ephemeral` lease transitions directly to `Reaped`
    ///   (returns the number of ephemeral datasets reaped).
    /// - Every non-empty, non-reaped `Persistent` lease transitions to `Retained`
    ///   (never lost).
    pub fn recover_after_crash(&mut self) -> usize {
        let mut reaped = 0usize;
        let mut i = 0usize;
        while i < N {
            let prev = self.slots[i].state;
            let next = lease_next_on_crash_recovery(self.slots[i].mode, prev);
            self.slots[i].state = next;
            if matches!(next, LeaseState::Reaped) {
                self.slots[i].active_refs = 0;
                self.slots[i].owner_dead = true;
                if !matches!(prev, LeaseState::Reaped | LeaseState::Empty) {
                    reaped += 1;
                    self.reaped_total = self.reaped_total.saturating_add(1);
                }
            } else if matches!(next, LeaseState::Retained) {
                self.slots[i].active_refs = 0;
                self.slots[i].owner_dead = true;
            }
            i += 1;
        }
        reaped
    }

    /// Returns the number of `Ephemeral` leases whose owner is dead and are not yet `Reaped`.
    #[must_use]
    pub fn ephemeral_leak_count(&self) -> usize {
        let mut leaks = 0usize;
        let mut i = 0usize;
        while i < N {
            let s = &self.slots[i];
            if matches!(s.mode, LeaseMode::Ephemeral)
                && s.owner_dead
                && s.active_refs == 0
                && !matches!(s.state, LeaseState::Empty | LeaseState::Reaped)
            {
                leaks += 1;
            }
            i += 1;
        }
        leaks
    }

    /// Returns the number of `Persistent` leases currently in [`LeaseState::Retained`].
    #[must_use]
    pub fn persistent_retained_count(&self) -> usize {
        let mut retained = 0usize;
        let mut i = 0usize;
        while i < N {
            let s = &self.slots[i];
            if matches!(s.mode, LeaseMode::Persistent) && matches!(s.state, LeaseState::Retained) {
                retained += 1;
            }
            i += 1;
        }
        retained
    }

    /// Returns total leases reaped over the lifetime of this table.
    #[must_use]
    pub const fn reaped_total(&self) -> u64 {
        self.reaped_total
    }

    /// Looks up a lease entry by generation-checked [`LeaseId`].
    #[must_use]
    pub fn get(&self, id: LeaseId) -> Option<&LeaseEntry> {
        let entry = self.slots.get(usize::from(id.slot))?;
        if entry.generation != id.generation || matches!(entry.state, LeaseState::Empty) {
            return None;
        }
        Some(entry)
    }
}

/// Unpacked snapshot of an [`AtomicLeaseSlot`] 64-bit atomic word.
///
/// Bit layout (64 bits, LSB to MSB):
/// - `[0..4)`  : `state` (`LeaseState as u8`)
/// - `[4..5)`  : `mode` (`LeaseMode as u8`)
/// - `[5..6)`  : `owner_dead` (`0` or `1`)
/// - `[6..32)` : `refcount` (26 bits, max [`MAX_ATOMIC_LEASE_REFS`])
/// - `[32..64)`: `generation` (32 bits)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtomicLeaseWord {
    /// Lifecycle state.
    pub state: LeaseState,
    /// Lifetime policy.
    pub mode: LeaseMode,
    /// Owner exit flag.
    pub owner_dead: bool,
    /// Active reference count.
    pub refcount: u32,
    /// Generation counter.
    pub generation: u32,
}

impl AtomicLeaseWord {
    /// Packs the fields into a single 64-bit word, failing closed if `refcount`
    /// exceeds 26 bits.
    pub const fn pack(self) -> Result<u64, LeaseError> {
        if self.refcount > MAX_ATOMIC_LEASE_REFS {
            return Err(LeaseError::CapacityExceeded);
        }
        let word = (self.state as u64)
            | ((self.mode as u64) << 4)
            | ((self.owner_dead as u64) << 5)
            | ((self.refcount as u64) << 6)
            | ((self.generation as u64) << 32);
        Ok(word)
    }

    /// Unpacks a 64-bit word, failing closed on invalid state or mode encodings.
    pub const fn unpack(word: u64) -> Option<Self> {
        let state = match LeaseState::from_raw((word & 0x0F) as u8) {
            Some(s) => s,
            None => return None,
        };
        let mode = match LeaseMode::from_raw(((word >> 4) & 0x01) as u8) {
            Some(m) => m,
            None => return None,
        };
        let owner_dead = ((word >> 5) & 0x01) != 0;
        let refcount = ((word >> 6) & (MAX_ATOMIC_LEASE_REFS as u64)) as u32;
        let generation = (word >> 32) as u32;
        Some(Self {
            state,
            mode,
            owner_dead,
            refcount,
            generation,
        })
    }
}

/// Lock-free single-word atomic lease slot verified under Loom DPOR.
pub struct AtomicLeaseSlot {
    word: AtomicU64,
}

impl AtomicLeaseSlot {
    /// Creates an active atomic lease slot with initial `refcount = 1`.
    pub fn new_active(mode: LeaseMode, generation: u32) -> Self {
        let word = AtomicLeaseWord {
            state: LeaseState::Active,
            mode,
            owner_dead: false,
            refcount: 1,
            generation,
        }
        .pack()
        .expect("initial refcount fits 26 bits");
        Self {
            word: AtomicU64::new(word),
        }
    }

    /// Returns the current unpacked snapshot.
    pub fn snapshot(&self) -> AtomicLeaseWord {
        AtomicLeaseWord::unpack(self.word.load(Ordering::Acquire))
            .expect("AtomicLeaseSlot always holds valid state/mode")
    }

    /// Attempts to acquire a reference for `expected_gen` while `Active`.
    pub fn try_acquire_ref(&self, expected_gen: u32) -> Result<u32, LeaseError> {
        loop {
            let cur_raw = self.word.load(Ordering::Acquire);
            let cur = AtomicLeaseWord::unpack(cur_raw).ok_or(LeaseError::InvalidTransition)?;
            if cur.generation != expected_gen {
                return Err(LeaseError::StaleGeneration);
            }
            if !cur.state.accepts_refs() {
                return Err(LeaseError::LeaseNotActive);
            }
            let next_refs = cur
                .refcount
                .checked_add(1)
                .ok_or(LeaseError::CapacityExceeded)?;
            let next_raw = AtomicLeaseWord {
                refcount: next_refs,
                ..cur
            }
            .pack()?;
            if self
                .word
                .compare_exchange_weak(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(next_refs);
            }
        }
    }

    /// Releases one reference and transitions to `Reaping` if ephemeral & owner dead.
    pub fn release_ref(&self, expected_gen: u32) -> Result<LeaseState, LeaseError> {
        loop {
            let cur_raw = self.word.load(Ordering::Acquire);
            let cur = AtomicLeaseWord::unpack(cur_raw).ok_or(LeaseError::InvalidTransition)?;
            if cur.generation != expected_gen {
                return Err(LeaseError::StaleGeneration);
            }
            if cur.state.is_terminal() {
                return Err(LeaseError::AlreadyDestroyed);
            }
            let next_refs = cur
                .refcount
                .checked_sub(1)
                .ok_or(LeaseError::InvalidTransition)?;
            let next_state = if next_refs == 0 && cur.owner_dead {
                lease_next_on_owner_exit(cur.mode, cur.state, 0)
            } else {
                cur.state
            };
            let next_raw = AtomicLeaseWord {
                state: next_state,
                refcount: next_refs,
                ..cur
            }
            .pack()?;
            if self
                .word
                .compare_exchange_weak(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(next_state);
            }
        }
    }

    /// Marks owner exit, transitioning `Persistent` to `Retained` or `Ephemeral` to `OwnerDead`/`Reaping`.
    pub fn notify_owner_exit(&self, expected_gen: u32) -> Result<LeaseState, LeaseError> {
        loop {
            let cur_raw = self.word.load(Ordering::Acquire);
            let cur = AtomicLeaseWord::unpack(cur_raw).ok_or(LeaseError::InvalidTransition)?;
            if cur.generation != expected_gen {
                return Err(LeaseError::StaleGeneration);
            }
            let next_state = lease_next_on_owner_exit(cur.mode, cur.state, cur.refcount);
            let next_raw = AtomicLeaseWord {
                state: next_state,
                owner_dead: true,
                ..cur
            }
            .pack()?;
            if self
                .word
                .compare_exchange_weak(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(next_state);
            }
        }
    }

    /// Attempts to claim and complete reaping (`Reaping -> Reaped`), returning
    /// `true` for the single winning thread and `false` otherwise.
    pub fn try_complete_reap(&self, expected_gen: u32) -> bool {
        loop {
            let cur_raw = self.word.load(Ordering::Acquire);
            let Some(cur) = AtomicLeaseWord::unpack(cur_raw) else {
                return false;
            };
            if cur.generation != expected_gen || !matches!(cur.state, LeaseState::Reaping) {
                return false;
            }
            let Ok(next_raw) = (AtomicLeaseWord {
                state: LeaseState::Reaped,
                refcount: 0,
                ..cur
            })
            .pack() else {
                return false;
            };
            if self
                .word
                .compare_exchange_weak(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Executes crash recovery on this slot (`Ephemeral -> Reaped`, `Persistent -> Retained`).
    pub fn recover_after_crash(&self, expected_gen: u32) -> Result<LeaseState, LeaseError> {
        loop {
            let cur_raw = self.word.load(Ordering::Acquire);
            let cur = AtomicLeaseWord::unpack(cur_raw).ok_or(LeaseError::InvalidTransition)?;
            if cur.generation != expected_gen {
                return Err(LeaseError::StaleGeneration);
            }
            let next_state = lease_next_on_crash_recovery(cur.mode, cur.state);
            let next_raw = AtomicLeaseWord {
                state: next_state,
                owner_dead: true,
                refcount: 0,
                ..cur
            }
            .pack()?;
            if self
                .word
                .compare_exchange_weak(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(next_state);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_reaps_zero_leak_and_persistent_survives_exit_and_crash() {
        let mut table = DatasetLeaseTable::<4>::new();
        let owner = LeaseOwner {
            uid: 1000,
            pid: 42,
            pidfd_gen: 7,
        };
        let eph = table
            .acquire_lease(owner, 100, LeaseMode::Ephemeral)
            .unwrap();
        let per = table
            .acquire_lease(owner, 200, LeaseMode::Persistent)
            .unwrap();
        let eph_crash = table
            .acquire_lease(owner, 300, LeaseMode::Ephemeral)
            .unwrap();

        assert_eq!(table.add_ref(eph).unwrap(), 2);
        assert_eq!(table.notify_owner_exit(eph).unwrap(), LeaseState::OwnerDead);
        assert_eq!(table.add_ref(eph), Err(LeaseError::LeaseNotActive));
        assert_eq!(table.release_ref(eph).unwrap(), LeaseState::OwnerDead);
        assert_eq!(table.release_ref(eph).unwrap(), LeaseState::Reaping);
        assert_eq!(table.ephemeral_leak_count(), 1);
        assert_eq!(table.reap_all(), 1);
        assert_eq!(table.ephemeral_leak_count(), 0);
        assert_eq!(table.get(eph).unwrap().state, LeaseState::Reaped);

        // Persistent survives owner exit and crash recovery.
        assert_eq!(table.notify_owner_exit(per).unwrap(), LeaseState::Retained);
        assert_eq!(table.recover_after_crash(), 1); // reaps eph_crash only
        assert_eq!(table.get(eph_crash).unwrap().state, LeaseState::Reaped);
        assert_eq!(table.get(per).unwrap().state, LeaseState::Retained);
        assert_eq!(table.persistent_retained_count(), 1);
        assert_eq!(table.reaped_total(), 2);

        // Stale generation fence blocks ABA reuse.
        let reused = table
            .acquire_lease(owner, 400, LeaseMode::Ephemeral)
            .unwrap();
        assert_eq!(table.get(eph), None);
        assert_eq!(table.add_ref(eph), Err(LeaseError::StaleGeneration));
        assert!(reused.generation > eph.generation);
    }

    #[test]
    fn atomic_lease_word_roundtrip_and_bounds() {
        let word = AtomicLeaseWord {
            state: LeaseState::OwnerDead,
            mode: LeaseMode::Ephemeral,
            owner_dead: true,
            refcount: MAX_ATOMIC_LEASE_REFS,
            generation: 0xDEAD_BEEF,
        };
        let packed = word.pack().unwrap();
        assert_eq!(AtomicLeaseWord::unpack(packed), Some(word));
        assert_eq!(
            (AtomicLeaseWord {
                refcount: MAX_ATOMIC_LEASE_REFS + 1,
                ..word
            })
            .pack(),
            Err(LeaseError::CapacityExceeded)
        );
        // Invalid state encoding fails closed.
        assert_eq!(AtomicLeaseWord::unpack(0x0F), None);
    }

    #[test]
    fn lease_epoch_guard_monotonic_and_absorbing_revoke() {
        let guard = LeaseEpochGuard::new();
        assert_eq!(guard.current_epoch(), 1);
        assert!(!guard.is_revoked());
        assert_eq!(guard.validate_lease_epoch(1), Ok(()));
        assert_eq!(
            guard.validate_lease_epoch(0),
            Err(LeaseError::StaleGeneration)
        );
        assert_eq!(
            guard.validate_lease_epoch(MAX_LEASE_EPOCH + 1),
            Err(LeaseError::StaleGeneration)
        );

        let e2 = guard.advance_epoch().expect("advance to 2");
        assert_eq!(e2, 2);
        assert_eq!(
            guard.validate_lease_epoch(1),
            Err(LeaseError::StaleGeneration)
        );
        assert_eq!(guard.validate_lease_epoch(2), Ok(()));

        guard.revoke();
        assert!(guard.is_revoked());
        assert_eq!(guard.current_epoch(), 2);
        assert_eq!(guard.advance_epoch(), Err(LeaseError::AlreadyDestroyed));
        assert_eq!(
            guard.validate_lease_epoch(2),
            Err(LeaseError::AlreadyDestroyed)
        );
    }
}
