//! Deterministic, zero-allocation `#![no_std]` `#![forbid(unsafe_code)]`
//! EDF + Priority + CBS + PIP real-time async executor and IRQ-safe wait-free
//! coalescing waker bitset for Elysia (`DAB-751`).
//!
//! Designed so kernel RT tasks can be polled as `core::future::Future` values
//! without touching a heap allocator on the hot path and without introducing
//! any `unsafe` code (using `core::task::Waker::noop()` paired with an atomic
//! coalescing wake mask).

use core::future::Future;
use core::pin::Pin;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::RtError;
use crate::cbs::{CbsParams, CbsServerState};

/// Maximum number of concurrent task slots in a single core-pinned executor.
pub const MAX_RT_TASKS: usize = 64;

/// Maximum number of PIP-tracked locks in [`RtAsyncExecutor`].
pub const MAX_PIP_LOCKS: usize = 16;

/// Opaque task slot handle (`0..MAX_RT_TASKS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TaskSlot(pub usize);

impl TaskSlot {
    /// Constructs a validated task slot index.
    #[inline]
    pub const fn new(index: usize) -> Result<Self, RtError> {
        if index < MAX_RT_TASKS {
            Ok(Self(index))
        } else {
            Err(RtError::CapacityExceeded)
        }
    }

    /// Returns the raw slot index.
    #[inline]
    pub const fn index(self) -> usize {
        self.0
    }
}

/// Lifecycle state of an executor task slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskLifecycle {
    /// Slot is free and available for `spawn`.
    Empty,
    /// Task is waiting for a wake signal or lock release.
    Waiting,
    /// Task is ready to be polled by the executor.
    Ready,
    /// Task is currently executing `poll()`.
    Polling,
    /// Task completed (`Poll::Ready`) or was cancelled.
    Done,
}

/// Result of a single executor poll step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollStep {
    /// No ready, unthrottled, unblocked task was available to poll.
    Idle,
    /// Task yielded `Poll::Pending` (and remains queued if re-woken mid-poll).
    Pending {
        /// Slot that was polled.
        slot: TaskSlot,
        /// `true` if the task's CBS server hit budget exhaustion this poll.
        throttled: bool,
        /// `true` if an IRQ or peer woke the slot while `poll()` was running.
        rewoken: bool,
    },
    /// Task completed with `Poll::Ready` and its slot was reclaimed.
    Completed {
        /// Slot that finished.
        slot: TaskSlot,
        /// `true` if the final poll also exhausted the task's CBS budget.
        throttled: bool,
    },
}

/// Outcome of attempting to acquire a PIP-protected lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOutcome {
    /// Lock was uncontended and acquired immediately.
    Acquired,
    /// Lock is held by `owner`; waiter is blocked and priority inheritance applied.
    Blocked {
        /// Current lock holder whose effective priority was boosted if needed.
        owner: TaskSlot,
    },
}

/// Fixed-capacity IRQ-safe wait-free coalescing waker bitset.
///
/// Duplicate wakes for the same slot coalesce idempotently into a single bit,
/// eliminating ring overflow and lost wakeups between IRQ producers and the
/// core-pinned executor consumer.
pub struct WakeBitset {
    bits: AtomicU64,
}

impl Default for WakeBitset {
    fn default() -> Self {
        Self::new()
    }
}

impl WakeBitset {
    /// Creates an empty wake bitset.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            bits: AtomicU64::new(0),
        }
    }

    /// Creates an empty wake bitset (non-`const` under `cfg(loom)`).
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            bits: AtomicU64::new(0),
        }
    }

    /// Marks `slot` as woken in a wait-free, IRQ-safe manner.
    ///
    /// Returns `true` if the bit transitioned from `0` to `1` (fresh wake),
    /// or `false` if it was already coalesced.
    #[inline]
    pub fn wake(&self, slot: TaskSlot) -> bool {
        if slot.0 >= MAX_RT_TASKS {
            return false;
        }
        let mask = 1u64 << slot.0;
        let prev = self.bits.fetch_or(mask, Ordering::Release);
        (prev & mask) == 0
    }

    /// Atomically swaps out and returns the full mask of woken slots.
    #[inline]
    pub fn take_all(&self) -> u64 {
        self.bits.swap(0, Ordering::AcqRel)
    }

    /// Atomically clears `slot` and returns whether it had been set.
    #[inline]
    pub fn take_slot(&self, slot: TaskSlot) -> bool {
        if slot.0 >= MAX_RT_TASKS {
            return false;
        }
        let mask = 1u64 << slot.0;
        let prev = self.bits.fetch_and(!mask, Ordering::AcqRel);
        (prev & mask) != 0
    }

    /// Returns a snapshot of currently pending wake bits.
    #[inline]
    pub fn snapshot(&self) -> u64 {
        self.bits.load(Ordering::Acquire)
    }
}

/// Per-task metadata stored inline in [`RtAsyncExecutor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtTaskMeta {
    /// Lifecycle state of this slot.
    pub lifecycle: TaskLifecycle,
    /// Immutable base priority (larger value = higher priority).
    pub base_priority: u8,
    /// Effective priority including transitive PIP boosts (`>= base_priority`).
    pub effective_priority: u8,
    /// Optional PIP lock ID this task is currently blocked waiting to acquire.
    pub waiting_on: Option<usize>,
    /// CBS runtime/deadline accounting state.
    pub cbs: CbsServerState,
}

/// Deterministic, zero-allocation core-pinned EDF/Priority/CBS/PIP async executor.
///
/// The executor manages up to `N` task slots (capped at [`MAX_RT_TASKS`]) and up
/// to `LOCKS` PIP-tracked locks (capped at [`MAX_PIP_LOCKS`]) entirely inline
/// without heap allocation.
pub struct RtAsyncExecutor<const N: usize = 16, const LOCKS: usize = MAX_PIP_LOCKS> {
    slots: [Option<RtTaskMeta>; N],
    lock_owners: [Option<usize>; LOCKS],
    active_count: usize,
    waker_bits: WakeBitset,
    /// Cumulative number of CBS throttling events observed.
    pub cbs_throttles: u64,
    /// Cumulative number of priority-inheritance boosts applied.
    pub pip_boosts: u64,
}

impl<const N: usize, const LOCKS: usize> Default for RtAsyncExecutor<N, LOCKS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const LOCKS: usize> RtAsyncExecutor<N, LOCKS> {
    /// Creates an empty executor with zero active tasks.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        assert!(N <= MAX_RT_TASKS);
        assert!(LOCKS <= MAX_PIP_LOCKS);
        Self {
            slots: [None; N],
            lock_owners: [None; LOCKS],
            active_count: 0,
            waker_bits: WakeBitset::new(),
            cbs_throttles: 0,
            pip_boosts: 0,
        }
    }

    /// Creates an empty executor with zero active tasks (non-`const` under `cfg(loom)`).
    #[cfg(loom)]
    pub fn new() -> Self {
        assert!(N <= MAX_RT_TASKS);
        assert!(LOCKS <= MAX_PIP_LOCKS);
        Self {
            slots: [None; N],
            lock_owners: [None; LOCKS],
            active_count: 0,
            waker_bits: WakeBitset::new(),
            cbs_throttles: 0,
            pip_boosts: 0,
        }
    }

    /// Returns the number of currently occupied (non-empty) task slots.
    #[inline]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Returns an immutable reference to a task slot's metadata, if occupied.
    #[inline]
    pub fn task_meta(&self, slot: TaskSlot) -> Option<&RtTaskMeta> {
        self.slots.get(slot.0).and_then(Option::as_ref)
    }

    /// Returns the lock owner slot for `lock_id`, if held.
    #[inline]
    pub fn lock_owner(&self, lock_id: usize) -> Option<TaskSlot> {
        self.lock_owners
            .get(lock_id)
            .copied()
            .flatten()
            .map(TaskSlot)
    }

    /// Spawns a new RT task slot with validated CBS parameters and marks it `Ready`.
    pub fn spawn(
        &mut self,
        base_priority: u8,
        params: CbsParams,
        now_ns: u64,
    ) -> Result<TaskSlot, RtError> {
        let cbs = CbsServerState::new(params, now_ns)?;
        let Some(idx) = self.slots.iter().position(Option::is_none) else {
            return Err(RtError::CapacityExceeded);
        };
        self.slots[idx] = Some(RtTaskMeta {
            lifecycle: TaskLifecycle::Ready,
            base_priority,
            effective_priority: base_priority,
            waiting_on: None,
            cbs,
        });
        self.active_count = self.active_count.saturating_add(1);
        Ok(TaskSlot(idx))
    }

    /// IRQ-safe wait-free wake for `slot`.
    ///
    /// Safe to call even while `slot` is currently inside `poll()`: the wake bit
    /// stays latched until `finish_poll()` consumes it, preventing lost wakeups.
    #[inline]
    pub fn wake_irq_safe(&self, slot: TaskSlot) -> bool {
        if slot.0 >= N {
            return false;
        }
        self.waker_bits.wake(slot)
    }

    /// Returns a shared reference to the underlying atomic wake bitset so IRQ
    /// handlers can trigger wakes without mutable access to the executor.
    #[inline]
    pub const fn waker_bitset(&self) -> &WakeBitset {
        &self.waker_bits
    }

    /// Drains pending atomic wake bits into task lifecycle states (`Waiting -> Ready`).
    pub fn sync_wakes(&mut self) {
        let mut mask = self.waker_bits.snapshot();
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if bit >= N {
                break;
            }
            if let Some(meta) = self.slots[bit].as_mut() {
                match meta.lifecycle {
                    TaskLifecycle::Waiting => {
                        let _ = self.waker_bits.take_slot(TaskSlot(bit));
                        meta.lifecycle = TaskLifecycle::Ready;
                    }
                    TaskLifecycle::Ready => {
                        let _ = self.waker_bits.take_slot(TaskSlot(bit));
                    }
                    TaskLifecycle::Polling => {
                        // Leave bit latched so `finish_poll()` cannot lose this wakeup.
                    }
                    TaskLifecycle::Empty | TaskLifecycle::Done => {
                        let _ = self.waker_bits.take_slot(TaskSlot(bit));
                    }
                }
            } else {
                let _ = self.waker_bits.take_slot(TaskSlot(bit));
            }
        }
    }

    /// Replenishes CBS budgets for any throttled task whose period deadline elapsed by `now_ns`.
    pub fn replenish_due(&mut self, now_ns: u64) {
        for slot in self.slots.iter_mut().flatten() {
            if slot.cbs.throttled && now_ns >= slot.cbs.deadline_ns {
                slot.cbs.on_job_arrival(now_ns);
            }
        }
    }

    /// Selects the highest-priority, earliest-deadline, lowest-slot ready task
    /// that is neither CBS-throttled nor blocked on a PIP lock.
    pub fn select_next_ready(&mut self, now_ns: u64) -> Option<TaskSlot> {
        self.sync_wakes();
        self.replenish_due(now_ns);

        let mut best: Option<(usize, u8, u64)> = None;
        for (idx, maybe_meta) in self.slots.iter().enumerate() {
            let Some(meta) = maybe_meta.as_ref() else {
                continue;
            };
            if meta.lifecycle != TaskLifecycle::Ready
                || meta.waiting_on.is_some()
                || meta.cbs.throttled
            {
                continue;
            }
            let cand_prio = meta.effective_priority;
            let cand_dl = meta.cbs.deadline_ns;
            let take = match best {
                None => true,
                Some((_, best_prio, best_dl)) => {
                    cand_prio > best_prio || (cand_prio == best_prio && cand_dl < best_dl)
                }
            };
            if take {
                best = Some((idx, cand_prio, cand_dl));
            }
        }
        best.map(|(idx, _, _)| TaskSlot(idx))
    }

    /// Transitions `slot` from `Ready` to `Polling` (clearing any stale wake bit
    /// before entering `Future::poll`).
    pub fn begin_poll(&mut self, slot: TaskSlot) -> Result<(), RtError> {
        let Some(meta) = self.slots.get_mut(slot.0).and_then(Option::as_mut) else {
            return Err(RtError::InvalidSchedule);
        };
        if meta.lifecycle != TaskLifecycle::Ready || meta.waiting_on.is_some() || meta.cbs.throttled
        {
            return Err(RtError::InvalidSchedule);
        }
        let _ = self.waker_bits.take_slot(slot);
        meta.lifecycle = TaskLifecycle::Polling;
        Ok(())
    }

    /// Completes a poll step for `slot`, debiting `elapsed_ns` against its CBS
    /// server, preserving any wake that arrived mid-poll, and reclaiming the
    /// slot if `completed == true`.
    pub fn finish_poll(
        &mut self,
        slot: TaskSlot,
        elapsed_ns: u64,
        now_ns: u64,
        completed: bool,
    ) -> Result<PollStep, RtError> {
        let rewoken = self.waker_bits.take_slot(slot);
        let Some(meta) = self.slots.get_mut(slot.0).and_then(Option::as_mut) else {
            return Err(RtError::InvalidSchedule);
        };
        if meta.lifecycle != TaskLifecycle::Polling {
            return Err(RtError::InvalidSchedule);
        }

        let throttled = meta.cbs.consume_and_check_throttle(elapsed_ns, now_ns);
        if throttled {
            self.cbs_throttles = self.cbs_throttles.saturating_add(1);
        }

        if completed {
            let old_wait = meta.waiting_on;
            self.slots[slot.0] = None;
            self.active_count = self.active_count.saturating_sub(1);
            if let Some(lock_id) = old_wait
                && let Some(owner_idx) = self.lock_owners.get(lock_id).copied().flatten()
            {
                self.propagate_recompute(owner_idx);
            }
            self.release_all_locks_for(slot.0);
            return Ok(PollStep::Completed { slot, throttled });
        }

        meta.lifecycle = if meta.waiting_on.is_some() {
            TaskLifecycle::Waiting
        } else if rewoken {
            TaskLifecycle::Ready
        } else {
            TaskLifecycle::Waiting
        };

        Ok(PollStep::Pending {
            slot,
            throttled,
            rewoken,
        })
    }

    /// Polls the single highest-priority / earliest-deadline ready future using
    /// `Waker::noop()` and zero heap allocation.
    pub fn poll_next_future<F, T>(
        &mut self,
        futures: &mut [Option<Pin<&mut F>>],
        now_ns: u64,
        elapsed_ns: u64,
    ) -> Result<PollStep, RtError>
    where
        F: Future<Output = T>,
    {
        let Some(slot) = self.select_next_ready(now_ns) else {
            return Ok(PollStep::Idle);
        };
        let Some(fut_opt) = futures.get_mut(slot.0) else {
            return Err(RtError::InvalidSchedule);
        };
        let Some(fut) = fut_opt.as_mut() else {
            return Err(RtError::InvalidSchedule);
        };

        self.begin_poll(slot)?;
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let completed = matches!(fut.as_mut().poll(&mut cx), Poll::Ready(_));
        if completed {
            *fut_opt = None;
        }
        self.finish_poll(slot, elapsed_ns, now_ns, completed)
    }

    /// Attempts to acquire `lock_id` on behalf of `waiter`, applying transitive
    /// Priority Inheritance Protocol (PIP) boosting if `lock_id` is contended.
    pub fn try_lock(&mut self, lock_id: usize, waiter: TaskSlot) -> Result<LockOutcome, RtError> {
        if lock_id >= LOCKS || waiter.0 >= N {
            return Err(RtError::CapacityExceeded);
        }
        if self.slots[waiter.0].is_none() {
            return Err(RtError::InvalidSchedule);
        }

        match self.lock_owners[lock_id] {
            None => {
                self.lock_owners[lock_id] = Some(waiter.0);
                if let Some(m) = self.slots[waiter.0].as_mut() {
                    m.waiting_on = None;
                }
                Ok(LockOutcome::Acquired)
            }
            Some(owner_idx) if owner_idx == waiter.0 => Ok(LockOutcome::Acquired),
            Some(owner_idx) => {
                if let Some(m) = self.slots[waiter.0].as_mut() {
                    m.waiting_on = Some(lock_id);
                    if m.lifecycle != TaskLifecycle::Polling {
                        m.lifecycle = TaskLifecycle::Waiting;
                    }
                }
                self.propagate_recompute(owner_idx);
                Ok(LockOutcome::Blocked {
                    owner: TaskSlot(owner_idx),
                })
            }
        }
    }

    /// Releases `lock_id` held by `holder`, recomputes `holder`'s exact effective
    /// priority (removing leaked boosts), and wakes the highest-priority /
    /// earliest-deadline waiter blocked on `lock_id`.
    pub fn unlock(
        &mut self,
        lock_id: usize,
        holder: TaskSlot,
    ) -> Result<Option<TaskSlot>, RtError> {
        if lock_id >= LOCKS || holder.0 >= N {
            return Err(RtError::CapacityExceeded);
        }
        if self.lock_owners[lock_id] != Some(holder.0) {
            return Err(RtError::InvalidSchedule);
        }
        self.lock_owners[lock_id] = None;
        self.propagate_recompute(holder.0);

        let woke = self.pick_best_waiter_for_lock(lock_id);
        if let Some(waiter_slot) = woke {
            if let Some(m) = self.slots[waiter_slot.0].as_mut() {
                m.waiting_on = None;
                m.lifecycle = TaskLifecycle::Ready;
            }
            self.lock_owners[lock_id] = Some(waiter_slot.0);
            self.recompute_effective_priority(waiter_slot.0);
        }
        Ok(woke)
    }

    /// Cancels `slot`, clearing any wait edge, restoring upstream PIP priorities,
    /// releasing any held locks (handing them to waiters), and reclaiming the slot.
    pub fn cancel_task(&mut self, slot: TaskSlot) -> Result<(), RtError> {
        if slot.0 >= N {
            return Err(RtError::CapacityExceeded);
        }
        let Some(meta) = self.slots[slot.0] else {
            return Err(RtError::InvalidSchedule);
        };
        let old_wait = meta.waiting_on;
        let _ = self.waker_bits.take_slot(slot);
        self.slots[slot.0] = None;
        self.active_count = self.active_count.saturating_sub(1);

        if let Some(lock_id) = old_wait
            && let Some(owner_idx) = self.lock_owners.get(lock_id).copied().flatten()
        {
            self.propagate_recompute(owner_idx);
        }
        self.release_all_locks_for(slot.0);
        Ok(())
    }

    fn release_all_locks_for(&mut self, holder_idx: usize) {
        for lock_id in 0..LOCKS {
            if self.lock_owners[lock_id] == Some(holder_idx) {
                self.lock_owners[lock_id] = None;
                if let Some(waiter_slot) = self.pick_best_waiter_for_lock(lock_id) {
                    if let Some(m) = self.slots[waiter_slot.0].as_mut() {
                        m.waiting_on = None;
                        m.lifecycle = TaskLifecycle::Ready;
                    }
                    self.lock_owners[lock_id] = Some(waiter_slot.0);
                    self.recompute_effective_priority(waiter_slot.0);
                }
            }
        }
    }

    fn pick_best_waiter_for_lock(&self, lock_id: usize) -> Option<TaskSlot> {
        let mut best: Option<(usize, u8, u64)> = None;
        for (idx, maybe_meta) in self.slots.iter().enumerate() {
            let Some(meta) = maybe_meta.as_ref() else {
                continue;
            };
            if meta.waiting_on != Some(lock_id) {
                continue;
            }
            let take = match best {
                None => true,
                Some((_, bp, bd)) => {
                    meta.effective_priority > bp
                        || (meta.effective_priority == bp && meta.cbs.deadline_ns < bd)
                }
            };
            if take {
                best = Some((idx, meta.effective_priority, meta.cbs.deadline_ns));
            }
        }
        best.map(|(idx, _, _)| TaskSlot(idx))
    }

    fn recompute_effective_priority(&mut self, task_idx: usize) {
        let Some(base_prio) = self.slots[task_idx].map(|m| m.base_priority) else {
            return;
        };
        let mut eff = base_prio;
        for (lock_id, owner_opt) in self.lock_owners.iter().enumerate() {
            if *owner_opt != Some(task_idx) {
                continue;
            }
            for waiter_meta in self.slots.iter().flatten() {
                if waiter_meta.waiting_on == Some(lock_id) && waiter_meta.effective_priority > eff {
                    eff = waiter_meta.effective_priority;
                }
            }
        }
        if let Some(meta) = self.slots[task_idx].as_mut() {
            if eff > meta.effective_priority {
                self.pip_boosts = self.pip_boosts.saturating_add(1);
            }
            meta.effective_priority = eff;
        }
    }

    fn propagate_recompute(&mut self, start_owner: usize) {
        let mut cur = start_owner;
        for _ in 0..N {
            let before = self.slots[cur].map(|m| m.effective_priority);
            self.recompute_effective_priority(cur);
            let after = self.slots[cur].map(|m| m.effective_priority);
            if before == after {
                break;
            }
            let Some(next_lock) = self.slots[cur].and_then(|m| m.waiting_on) else {
                break;
            };
            let Some(next_owner) = self.lock_owners.get(next_lock).copied().flatten() else {
                break;
            };
            if next_owner == cur {
                break;
            }
            cur = next_owner;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::pin;

    struct YieldOnce {
        yielded: bool,
    }

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            if !self.yielded {
                self.yielded = true;
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }
    }

    #[test]
    fn edf_priority_dispatch_and_cbs_throttle() {
        let mut exec = RtAsyncExecutor::<4, 2>::new();
        let params = CbsParams {
            runtime_ns: 200,
            period_ns: 1000,
        };
        let low = exec.spawn(10, params, 0).unwrap();
        let high_late = exec
            .spawn(
                50,
                CbsParams {
                    runtime_ns: 200,
                    period_ns: 2000,
                },
                0,
            )
            .unwrap();
        let high_early = exec.spawn(50, params, 0).unwrap();

        assert_eq!(exec.select_next_ready(0), Some(high_early));
        exec.begin_poll(high_early).unwrap();
        let step = exec.finish_poll(high_early, 200, 200, false).unwrap();
        assert_eq!(
            step,
            PollStep::Pending {
                slot: high_early,
                throttled: true,
                rewoken: false,
            }
        );
        // Throttled high_early must yield to high_late, then low.
        assert_eq!(exec.select_next_ready(200), Some(high_late));
        exec.cancel_task(high_late).unwrap();
        assert_eq!(exec.select_next_ready(200), Some(low));

        // After period elapses, high_early replenishes cleanly.
        exec.wake_irq_safe(high_early);
        assert_eq!(exec.select_next_ready(1000), Some(high_early));
    }

    #[test]
    fn transitive_pip_boost_and_exact_restore() {
        let mut exec = RtAsyncExecutor::<4, 2>::new();
        let params = CbsParams {
            runtime_ns: 500,
            period_ns: 1000,
        };
        let low = exec.spawn(10, params, 0).unwrap();
        let mid = exec.spawn(30, params, 0).unwrap();
        let high = exec.spawn(90, params, 0).unwrap();

        assert_eq!(exec.try_lock(0, low), Ok(LockOutcome::Acquired));
        assert_eq!(exec.try_lock(1, mid), Ok(LockOutcome::Acquired));
        assert_eq!(
            exec.try_lock(0, mid),
            Ok(LockOutcome::Blocked { owner: low })
        );
        assert_eq!(exec.task_meta(low).unwrap().effective_priority, 30);

        // High waits on lock 1 (held by mid, which waits on lock 0 held by low):
        // transitive boost elevates BOTH mid and low to 90.
        assert_eq!(
            exec.try_lock(1, high),
            Ok(LockOutcome::Blocked { owner: mid })
        );
        assert_eq!(exec.task_meta(mid).unwrap().effective_priority, 90);
        assert_eq!(exec.task_meta(low).unwrap().effective_priority, 90);

        // Releasing lock 0 hands it to mid and restores low exactly to base priority 10.
        assert_eq!(exec.unlock(0, low), Ok(Some(mid)));
        assert_eq!(exec.task_meta(low).unwrap().effective_priority, 10);
        // Releasing lock 1 hands it to high and restores mid exactly to base priority 30.
        assert_eq!(exec.unlock(1, mid), Ok(Some(high)));
        assert_eq!(exec.task_meta(mid).unwrap().effective_priority, 30);
    }

    #[test]
    fn wake_during_poll_prevents_lost_wakeup_and_polls_real_future() {
        let mut exec = RtAsyncExecutor::<2, 2>::new();
        let params = CbsParams {
            runtime_ns: 500,
            period_ns: 1000,
        };
        let slot = exec.spawn(40, params, 0).unwrap();

        let mut f0 = pin!(YieldOnce { yielded: false });
        let mut futs: [Option<Pin<&mut YieldOnce>>; 2] = [Some(f0.as_mut()), None];

        // First poll returns Pending; simulate mid-poll wake via wake_irq_safe after begin_poll.
        exec.begin_poll(slot).unwrap();
        assert!(exec.wake_irq_safe(slot));
        // Duplicate wake coalesces idempotently.
        assert!(!exec.wake_irq_safe(slot));
        let p = exec.finish_poll(slot, 10, 10, false).unwrap();
        assert_eq!(
            p,
            PollStep::Pending {
                slot,
                throttled: false,
                rewoken: true,
            }
        );
        assert_eq!(exec.select_next_ready(10), Some(slot));

        // Poll real Future twice until Poll::Ready(()), reclaiming slot cleanly.
        assert!(matches!(
            exec.poll_next_future(&mut futs, 20, 10).unwrap(),
            PollStep::Pending { .. }
        ));
        exec.wake_irq_safe(slot);
        assert!(matches!(
            exec.poll_next_future(&mut futs, 30, 10).unwrap(),
            PollStep::Completed { slot: s, .. } if s == slot
        ));
        assert_eq!(exec.active_count(), 0);
    }

    #[test]
    fn cancel_restores_upstream_pip_and_reclaims_slot() {
        let mut exec = RtAsyncExecutor::<3, 1>::new();
        let params = CbsParams {
            runtime_ns: 500,
            period_ns: 1000,
        };
        let low = exec.spawn(10, params, 0).unwrap();
        let high = exec.spawn(80, params, 0).unwrap();
        assert_eq!(exec.try_lock(0, low), Ok(LockOutcome::Acquired));
        assert_eq!(
            exec.try_lock(0, high),
            Ok(LockOutcome::Blocked { owner: low })
        );
        assert_eq!(exec.task_meta(low).unwrap().effective_priority, 80);
        exec.cancel_task(high).unwrap();
        assert_eq!(exec.task_meta(low).unwrap().effective_priority, 10);
        assert_eq!(exec.active_count(), 1);
        exec.cancel_task(low).unwrap();
        assert_eq!(exec.active_count(), 0);
        assert_eq!(exec.lock_owner(0), None);
    }

    #[test]
    fn unlock_and_finish_poll_complete_restore_upstream_pip_chain() {
        let mut exec = RtAsyncExecutor::<4, 3>::new();
        let params = CbsParams {
            runtime_ns: 500,
            period_ns: 1000,
        };
        // Case 1: unlock(0, low) must propagate priority drop upstream to root.
        let root = exec.spawn(10, params, 0).unwrap();
        let low = exec.spawn(10, params, 0).unwrap();
        let high = exec.spawn(90, params, 0).unwrap();

        assert_eq!(exec.try_lock(2, root), Ok(LockOutcome::Acquired));
        assert_eq!(exec.try_lock(0, low), Ok(LockOutcome::Acquired));
        assert_eq!(
            exec.try_lock(2, low),
            Ok(LockOutcome::Blocked { owner: root })
        );
        assert_eq!(
            exec.try_lock(0, high),
            Ok(LockOutcome::Blocked { owner: low })
        );
        assert_eq!(exec.task_meta(low).unwrap().effective_priority, 90);
        assert_eq!(exec.task_meta(root).unwrap().effective_priority, 90);

        assert_eq!(exec.unlock(0, low), Ok(Some(high)));
        assert_eq!(exec.task_meta(low).unwrap().effective_priority, 10);
        assert_eq!(exec.task_meta(root).unwrap().effective_priority, 10);

        // Case 2: finish_poll(..., completed = true) while Polling with waiting_on = Some(2)
        // must drop the waiter edge and restore root's effective priority.
        let poller = exec.spawn(85, params, 0).unwrap();
        exec.begin_poll(poller).unwrap();
        assert_eq!(
            exec.try_lock(2, poller),
            Ok(LockOutcome::Blocked { owner: root })
        );
        assert_eq!(exec.task_meta(root).unwrap().effective_priority, 85);
        assert!(matches!(
            exec.finish_poll(poller, 10, 10, true).unwrap(),
            PollStep::Completed { slot, .. } if slot == poller
        ));
        assert_eq!(exec.task_meta(root).unwrap().effective_priority, 10);
    }
}
