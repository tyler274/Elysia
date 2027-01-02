//! Async Priority Inheritance Protocol (PIP) lock table.
//!
//! Prevents unbounded priority inversion when a high-priority task awaits a
//! lock held by a lower-priority task across `.await` points. Supports
//! transitive inheritance chains, nested lock ownership, cycle/deadlock
//! detection, and exact priority restoration on release or waiter
//! cancellation.

use super::waker::MAX_TASKS;

/// Maximum number of PIP-protected locks managed by a [`PipLockTable`].
pub const MAX_PIP_LOCKS: usize = 32;

/// Typed identifier for a lock inside a [`PipLockTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipLockId(pub usize);

/// Errors returned by PIP lock operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipError {
    /// Lock index exceeds `NL`.
    InvalidLock,
    /// Task slot index exceeds `NT`.
    InvalidTask,
    /// Caller attempted to acquire a lock it already holds.
    AlreadyHeldByCaller,
    /// Caller attempted to release a lock held by another task or unlocked.
    NotHolder,
    /// Acquiring the lock would form a wait-for deadlock cycle.
    Deadlock,
}

/// Result of attempting to acquire a PIP lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipAcquire {
    /// Lock was uncontested and is now held by the caller.
    Acquired,
    /// Lock is held by `holder`; caller has been queued as a waiter and
    /// priority inheritance has been propagated up the wait-for chain.
    Contended {
        /// Task slot currently holding the lock.
        holder: usize,
    },
}

/// Per-lock metadata inside a [`PipLockTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipLockState {
    /// Task slot currently holding this lock, if any.
    pub holder: Option<usize>,
    /// Bitmask of task slots waiting on this lock (`bit i == task i`).
    pub waiters_mask: u64,
}

impl PipLockState {
    /// Creates an unlocked, uncontested PIP lock state.
    #[inline]
    pub const fn new() -> Self {
        Self {
            holder: None,
            waiters_mask: 0,
        }
    }
}

impl Default for PipLockState {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-size, zero-allocation Priority Inheritance Protocol lock table.
///
/// Generic over lock count `NL` (`<= MAX_PIP_LOCKS`) and task count `NT`
/// (`<= MAX_TASKS`) to keep unit and Kani model-checking bounds compact while
/// defaulting to [`AsyncPipMutexTable`] (`32` locks, `64` tasks).
#[derive(Clone, Copy, Debug)]
pub struct PipLockTable<const NL: usize = MAX_PIP_LOCKS, const NT: usize = MAX_TASKS> {
    locks: [PipLockState; NL],
    waiting_on: [Option<usize>; NT],
    inversions_detected: u64,
    boosts_applied: u64,
}

/// Default production PIP table (`32` locks, `64` tasks).
pub type AsyncPipMutexTable = PipLockTable<MAX_PIP_LOCKS, MAX_TASKS>;

/// Lightweight handle naming a lock within an executor's PIP table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsyncPipMutex {
    id: PipLockId,
}

impl AsyncPipMutex {
    /// Wraps a raw [`PipLockId`].
    #[inline]
    pub const fn new(id: PipLockId) -> Self {
        Self { id }
    }

    /// Returns the underlying lock identifier.
    #[inline]
    pub const fn id(self) -> PipLockId {
        self.id
    }
}

impl<const NL: usize, const NT: usize> Default for PipLockTable<NL, NT> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const NL: usize, const NT: usize> PipLockTable<NL, NT> {
    /// Creates a new unlocked PIP table.
    pub const fn new() -> Self {
        Self {
            locks: [PipLockState::new(); NL],
            waiting_on: [None; NT],
            inversions_detected: 0,
            boosts_applied: 0,
        }
    }

    /// Returns the current state of `lock_id` if valid.
    #[inline]
    pub fn lock_state(&self, lock_id: PipLockId) -> Option<PipLockState> {
        if lock_id.0 >= NL {
            return None;
        }
        Some(self.locks[lock_id.0])
    }

    /// Returns `true` if `task_slot` currently holds `lock_id`.
    #[inline]
    pub fn is_holder(&self, lock_id: PipLockId, task_slot: usize) -> bool {
        lock_id.0 < NL && task_slot < NT && self.locks[lock_id.0].holder == Some(task_slot)
    }

    /// Returns the lock a task is currently waiting on, if any.
    #[inline]
    pub fn waiting_on(&self, task_slot: usize) -> Option<PipLockId> {
        if task_slot >= NT {
            return None;
        }
        self.waiting_on[task_slot].map(PipLockId)
    }

    /// Returns how many times a higher-priority task blocked on a lower-priority holder.
    #[inline]
    pub const fn inversions_detected(&self) -> u64 {
        self.inversions_detected
    }

    /// Returns how many priority boosts have been applied across all chains.
    #[inline]
    pub const fn boosts_applied(&self) -> u64 {
        self.boosts_applied
    }

    /// Checks whether making `waiter` wait on `lock_id` creates a cycle.
    fn would_deadlock(&self, lock_id: usize, waiter: usize) -> bool {
        let mut current = self.locks[lock_id].holder;
        let mut steps = 0;
        while let Some(holder) = current {
            if holder == waiter {
                return true;
            }
            if steps >= NL {
                return true;
            }
            steps += 1;
            current = self.waiting_on[holder].and_then(|lid| self.locks[lid].holder);
        }
        false
    }

    /// Computes the exact effective priority for `task_slot` from its
    /// `base_priorities` entry and the maximum effective priority of waiters
    /// across all locks currently held by `task_slot`.
    fn compute_effective(
        &self,
        task_slot: usize,
        base_priorities: &[u8; NT],
        effective_priorities: &[u8; NT],
    ) -> u8 {
        let mut eff = base_priorities[task_slot];
        let mut li = 0;
        while li < NL {
            if self.locks[li].holder == Some(task_slot) {
                let mut mask = self.locks[li].waiters_mask;
                while mask != 0 {
                    let w = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    if w < NT && effective_priorities[w] > eff {
                        eff = effective_priorities[w];
                    }
                }
            }
            li += 1;
        }
        eff
    }

    /// Walks upward from `start_task` through `waiting_on -> holder` links,
    /// recomputing exact effective priorities in bounded `<= NL` steps.
    fn recompute_chain(
        &self,
        start_task: usize,
        base_priorities: &[u8; NT],
        effective_priorities: &mut [u8; NT],
    ) {
        let mut cur = Some(start_task);
        let mut steps = 0;
        while let Some(task) = cur {
            if task >= NT || steps > NL {
                break;
            }
            let next_eff = self.compute_effective(task, base_priorities, effective_priorities);
            effective_priorities[task] = next_eff;
            cur = self.waiting_on[task].and_then(|lid| self.locks[lid].holder);
            steps += 1;
        }
    }

    /// Attempts to acquire `lock_id` for `task_slot`.
    ///
    /// On contention, registers `task_slot` as a waiter, detects deadlock
    /// cycles before mutating state, and boosts every ancestor holder along
    /// the transitive wait-for chain so `holder.effective >= waiter.effective`.
    pub fn try_lock(
        &mut self,
        lock_id: PipLockId,
        task_slot: usize,
        _base_priorities: &[u8; NT],
        effective_priorities: &mut [u8; NT],
    ) -> Result<PipAcquire, PipError> {
        if lock_id.0 >= NL {
            return Err(PipError::InvalidLock);
        }
        if task_slot >= NT || task_slot >= MAX_TASKS {
            return Err(PipError::InvalidTask);
        }
        let lid = lock_id.0;
        match self.locks[lid].holder {
            None => {
                self.locks[lid].holder = Some(task_slot);
                self.waiting_on[task_slot] = None;
                Ok(PipAcquire::Acquired)
            }
            Some(holder) if holder == task_slot => Err(PipError::AlreadyHeldByCaller),
            Some(holder) => {
                if self.would_deadlock(lid, task_slot) {
                    return Err(PipError::Deadlock);
                }

                // Clear any previous wait link for this task before updating.
                if let Some(prev_lid) = self.waiting_on[task_slot] {
                    self.locks[prev_lid].waiters_mask &= !(1u64 << task_slot);
                }

                self.locks[lid].waiters_mask |= 1u64 << task_slot;
                self.waiting_on[task_slot] = Some(lid);

                let waiter_eff = effective_priorities[task_slot];
                if waiter_eff > effective_priorities[holder] {
                    self.inversions_detected = self.inversions_detected.saturating_add(1);
                }

                // Boost transitive chain strictly upward.
                let mut cur = Some(holder);
                let mut steps = 0;
                while let Some(h) = cur {
                    if h >= NT || steps >= NL {
                        break;
                    }
                    if effective_priorities[h] < waiter_eff {
                        effective_priorities[h] = waiter_eff;
                        self.boosts_applied = self.boosts_applied.saturating_add(1);
                    }
                    cur = self.waiting_on[h].and_then(|wl| self.locks[wl].holder);
                    steps += 1;
                }

                Ok(PipAcquire::Contended { holder })
            }
        }
    }

    /// Selects the highest effective-priority waiter on `lid` (tie-break: lowest slot).
    #[inline]
    fn pick_next_waiter(&self, lid: usize, effective_priorities: &[u8; NT]) -> Option<usize> {
        let mut mask = self.locks[lid].waiters_mask;
        let mut best: Option<(usize, u8)> = None;
        while mask != 0 {
            let w = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if w >= NT {
                continue;
            }
            let p = effective_priorities[w];
            match best {
                None => best = Some((w, p)),
                Some((bw, bp)) if p > bp || (p == bp && w < bw) => best = Some((w, p)),
                _ => {}
            }
        }
        best.map(|(w, _)| w)
    }

    /// Releases `lock_id` currently held by `task_slot`, restores `task_slot`'s
    /// effective priority (and any ancestor chain it still waits on), and
    /// hands ownership to the highest-priority waiting task if one exists.
    ///
    /// Returns `Ok(Some(new_holder))` when ownership transfers to a waiter so
    /// the executor can wake it immediately, or `Ok(None)` when uncontested.
    pub fn unlock(
        &mut self,
        lock_id: PipLockId,
        task_slot: usize,
        base_priorities: &[u8; NT],
        effective_priorities: &mut [u8; NT],
    ) -> Result<Option<usize>, PipError> {
        if lock_id.0 >= NL {
            return Err(PipError::InvalidLock);
        }
        if task_slot >= NT || task_slot >= MAX_TASKS {
            return Err(PipError::InvalidTask);
        }
        let lid = lock_id.0;
        if self.locks[lid].holder != Some(task_slot) {
            return Err(PipError::NotHolder);
        }

        let next_holder = self.pick_next_waiter(lid, effective_priorities);
        if let Some(nh) = next_holder {
            self.locks[lid].waiters_mask &= !(1u64 << nh);
            self.waiting_on[nh] = None;
            self.locks[lid].holder = Some(nh);
            // Recompute new holder's effective priority in case other waiters remain.
            effective_priorities[nh] =
                self.compute_effective(nh, base_priorities, effective_priorities);
        } else {
            self.locks[lid].holder = None;
        }

        // Restore previous holder's effective priority and propagate upward.
        self.recompute_chain(task_slot, base_priorities, effective_priorities);
        Ok(next_holder)
    }

    /// Cancels a pending waiter on `lock_id` and immediately restores exact
    /// effective priorities along the wait-for chain.
    pub fn cancel_waiter(
        &mut self,
        lock_id: PipLockId,
        task_slot: usize,
        base_priorities: &[u8; NT],
        effective_priorities: &mut [u8; NT],
    ) -> Result<bool, PipError> {
        if lock_id.0 >= NL {
            return Err(PipError::InvalidLock);
        }
        if task_slot >= NT || task_slot >= MAX_TASKS {
            return Err(PipError::InvalidTask);
        }
        let lid = lock_id.0;
        let bit = 1u64 << task_slot;
        if (self.locks[lid].waiters_mask & bit) == 0 {
            return Ok(false);
        }
        self.locks[lid].waiters_mask &= !bit;
        if self.waiting_on[task_slot] == Some(lid) {
            self.waiting_on[task_slot] = None;
        }
        if let Some(holder) = self.locks[lid].holder {
            self.recompute_chain(holder, base_priorities, effective_priorities);
        }
        Ok(true)
    }

    /// Releases every lock currently held by `task_slot` (used on task cancel),
    /// returning the bitmask of newly unblocked next holders to wake.
    pub fn release_all_for_task(
        &mut self,
        task_slot: usize,
        base_priorities: &[u8; NT],
        effective_priorities: &mut [u8; NT],
    ) -> u64 {
        if task_slot >= NT || task_slot >= MAX_TASKS {
            return 0;
        }
        // First clear any wait link held by this task.
        if let Some(wait_lid) = self.waiting_on[task_slot] {
            let _ = self.cancel_waiter(
                PipLockId(wait_lid),
                task_slot,
                base_priorities,
                effective_priorities,
            );
        }
        let mut wake_mask = 0u64;
        let mut li = 0;
        while li < NL {
            if self.locks[li].holder == Some(task_slot)
                && let Ok(Some(next_holder)) = self.unlock(
                    PipLockId(li),
                    task_slot,
                    base_priorities,
                    effective_priorities,
                )
            {
                wake_mask |= 1u64 << next_holder;
            }
            li += 1;
        }
        wake_mask
    }
}
