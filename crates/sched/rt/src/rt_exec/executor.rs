//! Core-pinned, zero-allocation EDF + Priority + CBS async executor.
//!
//! Tasks live inside a fixed-size inline slab ([`MAX_TASKS`]) with compile-time
//! payload size enforcement ([`MAX_FUTURE_BYTES`]). There is no work stealing,
//! no dynamic allocation, and no `unsafe` code anywhere on the dispatch path.

use core::task::Poll;

use super::cbs::{CbsError, CbsParams, CbsState};
use super::pip::{MAX_PIP_LOCKS, PipAcquire, PipError, PipLockId, PipLockTable};
use super::waker::{MAX_TASKS, RtWaker, TaskId, WakerRing};

/// Compile-time upper bound on a single inline task state machine size (bytes).
pub const MAX_FUTURE_BYTES: usize = 256;

/// Lifecycle state of a slab slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    /// Slot is empty and available for spawning.
    Free,
    /// Task is runnable and eligible for dispatch (subject to CBS throttling).
    Ready,
    /// Task returned `Poll::Pending` and is waiting on an external or PIP wake.
    Waiting,
    /// Task is actively executing its `poll()` method.
    Running,
}

/// Errors produced when spawning or managing tasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecError {
    /// All slab slots are occupied.
    SlabFull,
    /// Provided CBS reservation parameters are invalid.
    InvalidCbs(CbsError),
    /// Referenced [`TaskId`] is out of range, free, or stale (generation mismatch).
    InvalidTask,
}

/// Scheduling configuration supplied when spawning a task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskConfig {
    /// Static base priority (`0` lowest ..= `255` highest urgency).
    pub priority: u8,
    /// Absolute deadline in nanoseconds for the initial job.
    pub deadline_ns: u64,
    /// Constant Bandwidth Server reservation for runaway isolation.
    pub cbs: CbsParams,
}

/// Outcome of a single [`RtExecutor::step`] dispatch iteration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome<O> {
    /// No ready, unthrottled task was eligible at `now_ns`.
    Idle,
    /// Task `id` was polled and returned `Poll::Pending`.
    Pending {
        /// Polled task identifier.
        id: TaskId,
        /// `true` if CBS budget exhaustion throttled this task.
        throttled: bool,
        /// `true` if a concurrent wake arrived while `poll()` was running.
        rewoken_during_poll: bool,
    },
    /// Task `id` completed with `output` and released its slab slot.
    Completed {
        /// Completed task identifier.
        id: TaskId,
        /// Final output value.
        output: O,
        /// `true` if completion occurred after `deadline_ns`.
        deadline_missed: bool,
    },
}

/// Execution context handed to [`RtFuture::poll`].
///
/// Carries the wait-free [`RtWaker`], current timestamp, task identity,
/// effective priority, and direct PIP lock access for `.await`-safe locking.
pub struct RtContext<'a, const NL: usize = MAX_PIP_LOCKS, const NT: usize = MAX_TASKS> {
    waker: RtWaker<'a>,
    now_ns: u64,
    effective_priority: u8,
    pip: &'a mut PipLockTable<NL, NT>,
    base_priorities: &'a [u8; NT],
    effective_priorities: &'a mut [u8; NT],
    ring: &'a WakerRing,
    pending_deadline_ns: &'a mut u64,
}

impl<'a, const NL: usize, const NT: usize> RtContext<'a, NL, NT> {
    /// Returns the wait-free waker bound to the currently polled task.
    pub const fn waker(&self) -> RtWaker<'a> {
        self.waker
    }

    /// Returns the identifier of the currently polled task.
    pub const fn task_id(&self) -> TaskId {
        self.waker.task_id()
    }

    /// Returns the executor timestamp in nanoseconds at dispatch time.
    pub const fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// Returns the task's current effective priority (including any PIP boost).
    pub const fn effective_priority(&self) -> u8 {
        self.effective_priority
    }

    /// Updates the task's next absolute deadline (used by periodic RT tasks).
    pub fn set_deadline_ns(&mut self, next_deadline_ns: u64) {
        *self.pending_deadline_ns = next_deadline_ns;
    }

    /// Returns `true` if the current task holds `lock_id` (including via
    /// ownership transfer from a previous holder's [`Self::unlock`]).
    pub fn holds_lock(&self, lock_id: PipLockId) -> bool {
        self.pip
            .is_holder(lock_id, self.waker.task_id().slot_index())
    }

    /// Attempts to acquire a PIP-protected lock on behalf of the current task.
    pub fn try_lock(&mut self, lock_id: PipLockId) -> Result<PipAcquire, PipError> {
        self.pip.try_lock(
            lock_id,
            self.waker.task_id().slot_index(),
            self.base_priorities,
            self.effective_priorities,
        )
    }

    /// Releases a PIP-protected lock and wakes the highest-priority waiter if any.
    pub fn unlock(&mut self, lock_id: PipLockId) -> Result<Option<usize>, PipError> {
        let next = self.pip.unlock(
            lock_id,
            self.waker.task_id().slot_index(),
            self.base_priorities,
            self.effective_priorities,
        )?;
        if let Some(next_slot) = next {
            self.ring.wake(next_slot);
        }
        Ok(next)
    }

    /// Cancels a pending wait on `lock_id` and restores ancestor priorities.
    pub fn cancel_waiter(&mut self, lock_id: PipLockId) -> Result<bool, PipError> {
        self.pip.cancel_waiter(
            lock_id,
            self.waker.task_id().slot_index(),
            self.base_priorities,
            self.effective_priorities,
        )
    }
}

/// Zero-allocation, `#![no_std]` future trait polled by [`RtExecutor`].
///
/// Implementing tasks as a compact state-machine enum avoids `Box`, vtables,
/// and `unsafe` `RawWaker` construction while guaranteeing bounded slot size
/// (`<= MAX_FUTURE_BYTES`).
pub trait RtFuture {
    /// Result produced when the task completes.
    type Output;

    /// Advances the task state machine without blocking.
    fn poll(&mut self, cx: &mut RtContext<'_>) -> Poll<Self::Output>;
}

/// Snapshot metadata for one slab slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskMeta {
    /// Current lifecycle state.
    pub state: TaskState,
    /// Generation counter for ABA-safe [`TaskId`] checks.
    pub generation: u32,
    /// Static base priority (`0..=255`).
    pub base_priority: u8,
    /// Active effective priority (may be boosted above `base_priority` by PIP).
    pub effective_priority: u8,
    /// Absolute task deadline in nanoseconds.
    pub deadline_ns: u64,
    /// Associated CBS server state.
    pub cbs: CbsState,
    /// Total poll invocations completed for this task.
    pub polls: u64,
    /// Total completions recorded past `deadline_ns`.
    pub deadline_misses: u64,
}

impl TaskMeta {
    const fn empty() -> Self {
        Self {
            state: TaskState::Free,
            generation: 0,
            base_priority: 0,
            effective_priority: 0,
            deadline_ns: 0,
            cbs: CbsState {
                params: CbsParams {
                    runtime_ns: 1,
                    period_ns: 1,
                },
                budget_ns: 0,
                virtual_deadline_ns: 0,
                next_release_ns: 0,
                throttled_count: 0,
            },
            polls: 0,
            deadline_misses: 0,
        }
    }
}

/// Pure dispatch-candidate descriptor used by [`select_next_ready_index`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchCandidate {
    /// `true` if the task is runnable (`TaskState::Ready`).
    pub ready: bool,
    /// `true` if the task's CBS server is currently throttled.
    pub throttled: bool,
    /// Effective priority (`0..=255`, higher is more urgent).
    pub effective_priority: u8,
    /// CBS virtual deadline in nanoseconds (earliest wins tie).
    pub cbs_deadline_ns: u64,
    /// Absolute task deadline in nanoseconds (secondary tie-breaker).
    pub deadline_ns: u64,
}

/// Deterministic, non-work-stealing Priority + EDF selector.
///
/// Eligible candidates must satisfy `ready && !throttled`. Ordering is total:
/// 1. Highest `effective_priority`
/// 2. Earliest `cbs_deadline_ns` (EDF)
/// 3. Earliest `deadline_ns`
/// 4. Lowest slice index
#[inline]
pub fn select_next_ready_index(candidates: &[DispatchCandidate]) -> Option<usize> {
    let mut best: Option<(usize, DispatchCandidate)> = None;
    let mut i = 0;
    while i < candidates.len() {
        let c = candidates[i];
        if c.ready && !c.throttled {
            match best {
                None => best = Some((i, c)),
                Some((_, b)) => {
                    let better = c.effective_priority > b.effective_priority
                        || (c.effective_priority == b.effective_priority
                            && (c.cbs_deadline_ns < b.cbs_deadline_ns
                                || (c.cbs_deadline_ns == b.cbs_deadline_ns
                                    && c.deadline_ns < b.deadline_ns)));
                    if better {
                        best = Some((i, c));
                    }
                }
            }
        }
        i += 1;
    }
    best.map(|(idx, _)| idx)
}

/// Core-pinned, zero-allocation, non-work-stealing async executor.
///
/// Holds up to [`MAX_TASKS`] inline tasks, a wait-free [`WakerRing`], and a
/// fixed-size [`PipLockTable`] with zero heap allocation on any operation.
pub struct RtExecutor<T, const N: usize = MAX_TASKS> {
    core_id: u32,
    slots: [Option<T>; N],
    meta: [TaskMeta; N],
    base_priorities: [u8; MAX_TASKS],
    effective_priorities: [u8; MAX_TASKS],
    /// Bit `i` is `1` iff slot `i` is occupied (`meta[i].state != TaskState::Free`).
    occupied_mask: u64,
    /// Bit `i` is `1` iff slot `i` is runnable (`meta[i].state == TaskState::Ready`).
    ready_mask: u64,
    active_count: usize,
    total_deadline_misses: u64,
    total_throttles: u64,
    waker_ring: WakerRing,
    pip: PipLockTable<MAX_PIP_LOCKS, MAX_TASKS>,
}

impl<T: RtFuture, const N: usize> RtExecutor<T, N> {
    /// Creates a new empty executor pinned logically to `core_id`.
    ///
    /// Enforces `N <= MAX_TASKS` and `size_of::<T>() <= MAX_FUTURE_BYTES` at
    /// compile time.
    #[cfg(not(loom))]
    pub const fn new(core_id: u32) -> Self {
        assert!(N > 0 && N <= MAX_TASKS, "slab size must be in 1..=64");
        assert!(
            core::mem::size_of::<T>() <= MAX_FUTURE_BYTES,
            "task future exceeds MAX_FUTURE_BYTES (256)"
        );
        Self {
            core_id,
            slots: [const { None }; N],
            meta: [TaskMeta::empty(); N],
            base_priorities: [0; MAX_TASKS],
            effective_priorities: [0; MAX_TASKS],
            occupied_mask: 0,
            ready_mask: 0,
            active_count: 0,
            total_deadline_misses: 0,
            total_throttles: 0,
            waker_ring: WakerRing::new(),
            pip: PipLockTable::new(),
        }
    }

    /// Creates a new empty executor pinned logically to `core_id` under Loom.
    #[cfg(loom)]
    pub fn new(core_id: u32) -> Self {
        assert!(N > 0 && N <= MAX_TASKS, "slab size must be in 1..=64");
        assert!(
            core::mem::size_of::<T>() <= MAX_FUTURE_BYTES,
            "task future exceeds MAX_FUTURE_BYTES (256)"
        );
        Self {
            core_id,
            slots: [const { None }; N],
            meta: [TaskMeta::empty(); N],
            base_priorities: [0; MAX_TASKS],
            effective_priorities: [0; MAX_TASKS],
            occupied_mask: 0,
            ready_mask: 0,
            active_count: 0,
            total_deadline_misses: 0,
            total_throttles: 0,
            waker_ring: WakerRing::new(),
            pip: PipLockTable::new(),
        }
    }

    /// Returns the bitmask of currently occupied slab slots.
    #[inline]
    pub const fn occupied_mask(&self) -> u64 {
        self.occupied_mask
    }

    /// Returns the bitmask of currently runnable (`TaskState::Ready`) slab slots.
    #[inline]
    pub const fn ready_mask(&self) -> u64 {
        self.ready_mask
    }

    /// Returns the logical core ID this executor is pinned to.
    pub const fn core_id(&self) -> u32 {
        self.core_id
    }

    /// Returns the number of currently occupied slab slots.
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Returns the cumulative count of deadline misses observed on completion.
    pub const fn total_deadline_misses(&self) -> u64 {
        self.total_deadline_misses
    }

    /// Returns the cumulative count of CBS budget-exhaustion throttle events.
    pub const fn total_throttles(&self) -> u64 {
        self.total_throttles
    }

    /// Returns a shared reference to the wait-free [`WakerRing`].
    pub const fn waker_ring(&self) -> &WakerRing {
        &self.waker_ring
    }

    /// Returns a shared reference to the executor's PIP lock table.
    pub const fn pip_table(&self) -> &PipLockTable<MAX_PIP_LOCKS, MAX_TASKS> {
        &self.pip
    }

    /// Returns metadata for `id` if the slot is occupied and generation matches.
    pub fn task_meta(&self, id: TaskId) -> Option<TaskMeta> {
        let slot = id.slot_index();
        if slot >= N {
            return None;
        }
        let m = self.meta[slot];
        if m.state == TaskState::Free || m.generation != id.generation {
            return None;
        }
        let mut out = m;
        out.effective_priority = self.effective_priorities[slot];
        Some(out)
    }

    /// Returns a wait-free [`RtWaker`] for `id` if valid.
    pub fn waker_for(&self, id: TaskId) -> Option<RtWaker<'_>> {
        self.task_meta(id)?;
        Some(RtWaker::new(id, &self.waker_ring))
    }

    /// Spawns `task` into the first free slab slot in `O(1)` without allocating.
    pub fn spawn(&mut self, task: T, cfg: TaskConfig, now_ns: u64) -> Result<TaskId, ExecError> {
        // Validate CBS parameters before mutating slab state.
        let _ = cfg.cbs.utilization_ppm().map_err(ExecError::InvalidCbs)?;

        let valid_mask = if N == 64 { u64::MAX } else { (1u64 << N) - 1 };
        let free_mask = (!self.occupied_mask) & valid_mask;
        if free_mask == 0 {
            return Err(ExecError::SlabFull);
        }
        let i = free_mask.trailing_zeros() as usize;
        let bit = 1u64 << i;
        let generation = self.meta[i].generation.wrapping_add(1).max(1);
        let mut m = TaskMeta::empty();
        m.state = TaskState::Ready;
        m.generation = generation;
        m.base_priority = cfg.priority;
        m.effective_priority = cfg.priority;
        m.deadline_ns = cfg.deadline_ns;
        m.cbs = CbsState::new(cfg.cbs, now_ns);
        self.meta[i] = m;
        self.base_priorities[i] = cfg.priority;
        self.effective_priorities[i] = cfg.priority;
        self.slots[i] = Some(task);
        self.occupied_mask |= bit;
        self.ready_mask |= bit;
        self.active_count += 1;
        // Ensure no stale wake bit lingers from a prior generation.
        let _ = self.waker_ring.take_slot_wake(i);
        Ok(TaskId::new(i as u16, generation))
    }

    /// Marks `id` runnable via the wait-free waker ring.
    ///
    /// Returns `Err(ExecError::InvalidTask)` if the handle is stale or free.
    pub fn wake(&self, id: TaskId) -> Result<bool, ExecError> {
        if self.task_meta(id).is_none() {
            return Err(ExecError::InvalidTask);
        }
        Ok(self
            .waker_ring
            .wake_with_gen(id.slot_index(), id.generation))
    }

    /// Cancels `id`, releases any PIP locks it held, wakes newly unblocked
    /// waiters, restores ancestor priorities, and frees its slab slot.
    pub fn cancel(&mut self, id: TaskId) -> Result<(), ExecError> {
        let slot = id.slot_index();
        if slot >= N
            || self.meta[slot].state == TaskState::Free
            || self.meta[slot].generation != id.generation
        {
            return Err(ExecError::InvalidTask);
        }

        let wake_mask = self.pip.release_all_for_task(
            slot,
            &self.base_priorities,
            &mut self.effective_priorities,
        );
        let mut mask = wake_mask;
        while mask != 0 {
            let w = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            self.waker_ring.wake(w);
        }

        self.slots[slot] = None;
        let saved_gen = self.meta[slot].generation;
        self.meta[slot] = TaskMeta::empty();
        self.meta[slot].generation = saved_gen;
        self.base_priorities[slot] = 0;
        self.effective_priorities[slot] = 0;
        let bit = 1u64 << slot;
        self.occupied_mask &= !bit;
        self.ready_mask &= !bit;
        let _ = self.waker_ring.take_slot_wake(slot);
        self.active_count = self.active_count.saturating_sub(1);
        Ok(())
    }

    /// Transfers latched wake bits from the wait-free [`WakerRing`] into slab
    /// readiness states, applying CBS arrival accounting.
    pub fn ingest_wakes(&mut self, now_ns: u64) {
        let mut mask = self.waker_ring.drain_mask();
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if slot < N && self.meta[slot].state == TaskState::Waiting {
                self.meta[slot].cbs.on_arrival(now_ns);
                self.meta[slot].state = TaskState::Ready;
                self.ready_mask |= 1u64 << slot;
            }
        }
    }

    /// Selects the highest-priority / earliest-deadline eligible task slot at
    /// `now_ns` after ingesting any pending wakes.
    ///
    /// Scans only set bits in [`Self::ready_mask`] with zero intermediate
    /// `[DispatchCandidate; N]` stack copy, preserving the exact total order
    /// of [`select_next_ready_index`].
    pub fn select_next(&mut self, now_ns: u64) -> Option<usize> {
        self.ingest_wakes(now_ns);
        let mut mask = self.ready_mask;
        let mut best: Option<(usize, u8, u64, u64)> = None;
        while mask != 0 {
            let i = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let m = &self.meta[i];
            if m.cbs.is_throttled(now_ns) {
                continue;
            }
            let eff = self.effective_priorities[i];
            let cbs_dl = m.cbs.virtual_deadline_ns;
            let dl = m.deadline_ns;
            match best {
                None => best = Some((i, eff, cbs_dl, dl)),
                Some((_, b_eff, b_cbs_dl, b_dl)) => {
                    let better = eff > b_eff
                        || (eff == b_eff
                            && (cbs_dl < b_cbs_dl || (cbs_dl == b_cbs_dl && dl < b_dl)));
                    if better {
                        best = Some((i, eff, cbs_dl, dl));
                    }
                }
            }
        }
        best.map(|(idx, _, _, _)| idx)
    }

    /// Executes one deterministic scheduling step at timestamp `now_ns`,
    /// debiting `elapsed_ns` from the polled task's CBS server.
    ///
    /// Guarantees zero lost wakeups: any wake latched while `poll()` executes
    /// keeps the task in [`TaskState::Ready`] rather than transitioning it to
    /// [`TaskState::Waiting`].
    pub fn step(&mut self, now_ns: u64, elapsed_ns: u64) -> StepOutcome<T::Output> {
        let Some(slot) = self.select_next(now_ns) else {
            return StepOutcome::Idle;
        };

        let generation = self.meta[slot].generation;
        let id = TaskId::new(slot as u16, generation);

        // Clear any wake bit for this slot BEFORE entering `poll()` so a wake
        // occurring during `poll()` is unambiguously observed afterwards.
        let _ = self.waker_ring.take_slot_wake(slot);
        self.meta[slot].state = TaskState::Running;
        let bit = 1u64 << slot;
        self.ready_mask &= !bit;
        let eff_prio = self.effective_priorities[slot];
        let mut next_deadline = self.meta[slot].deadline_ns;

        let poll_res = {
            let Some(task) = self.slots[slot].as_mut() else {
                return StepOutcome::Idle;
            };
            let waker = RtWaker::new(id, &self.waker_ring);
            let mut cx = RtContext {
                waker,
                now_ns,
                effective_priority: eff_prio,
                pip: &mut self.pip,
                base_priorities: &self.base_priorities,
                effective_priorities: &mut self.effective_priorities,
                ring: &self.waker_ring,
                pending_deadline_ns: &mut next_deadline,
            };
            task.poll(&mut cx)
        };

        self.meta[slot].deadline_ns = next_deadline;
        self.meta[slot].polls = self.meta[slot].polls.saturating_add(1);
        self.meta[slot].effective_priority = self.effective_priorities[slot];

        match poll_res {
            Poll::Ready(output) => {
                let deadline_missed = now_ns.saturating_add(elapsed_ns) > next_deadline;
                if deadline_missed {
                    self.total_deadline_misses = self.total_deadline_misses.saturating_add(1);
                }
                // Release any locks held by the completing task and wake waiters.
                let wake_mask = self.pip.release_all_for_task(
                    slot,
                    &self.base_priorities,
                    &mut self.effective_priorities,
                );
                let mut mask = wake_mask;
                while mask != 0 {
                    let w = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    self.waker_ring.wake(w);
                }
                self.slots[slot] = None;
                self.meta[slot] = TaskMeta::empty();
                self.meta[slot].generation = generation;
                self.base_priorities[slot] = 0;
                self.effective_priorities[slot] = 0;
                self.occupied_mask &= !bit;
                self.ready_mask &= !bit;
                let _ = self.waker_ring.take_slot_wake(slot);
                self.active_count = self.active_count.saturating_sub(1);
                StepOutcome::Completed {
                    id,
                    output,
                    deadline_missed,
                }
            }
            Poll::Pending => {
                let charge = self.meta[slot]
                    .cbs
                    .charge(elapsed_ns, now_ns.saturating_add(elapsed_ns));
                if charge.throttled {
                    self.total_throttles = self.total_throttles.saturating_add(1);
                }
                // Preserve any wakeup issued while `poll()` ran.
                let rewoken = self.waker_ring.take_slot_wake(slot);
                self.meta[slot].state = if rewoken {
                    self.ready_mask |= bit;
                    TaskState::Ready
                } else {
                    TaskState::Waiting
                };
                StepOutcome::Pending {
                    id,
                    throttled: charge.throttled,
                    rewoken_during_poll: rewoken,
                }
            }
        }
    }
}
