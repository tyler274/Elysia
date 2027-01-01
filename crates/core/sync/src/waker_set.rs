//! Waker registration and notification set.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::{
    pin::Pin,
    task::{Context, Poll, Waker},
};

use elysia_core::CpuOps;

use super::spinlock::SpinLockIrq;

/// RAII guard owning one registration token inside a `SpinLockIrq<WakerSet, C>`.
///
/// Replaces any previous token under the queue lock and removes the active
/// token on [`Self::clear`] or [`Drop`], preventing signal-interrupted or
/// cancelled waits from leaking stale wakers.
pub struct WakerTokenGuard<'a, C: CpuOps> {
    queue: &'a SpinLockIrq<WakerSet, C>,
    token: Option<u64>,
}

impl<'a, C: CpuOps> WakerTokenGuard<'a, C> {
    /// Creates an empty guard bound to `queue`.
    #[must_use]
    pub const fn new(queue: &'a SpinLockIrq<WakerSet, C>) -> Self {
        Self { queue, token: None }
    }

    /// Replaces any prior registration with `waker` under `queue`'s lock.
    pub fn replace(&mut self, waker: &Waker) {
        let mut wq = self.queue.lock_save_irq();
        if let Some(old) = self.token.take() {
            wq.remove(old);
        }
        self.token = Some(wq.register(waker));
    }

    /// Removes the active registration token, if any.
    pub fn clear(&mut self) {
        if let Some(old) = self.token.take() {
            self.queue.lock_save_irq().remove(old);
        }
    }
}

impl<C: CpuOps> Drop for WakerTokenGuard<'_, C> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Default upper bound on distinct wakers stored in a single [`WakerSet`].
///
/// Repeated polls from the same task are deduplicated via [`Waker::will_wake`]
/// and never consume extra slots; distinct waiters past this cap trigger a
/// lock-free overflow self-wake so no wakeup can be lost while memory stays
/// strictly bounded.
pub const DEFAULT_MAX_WAKERS: usize = 64;

/// Sentinel token returned when [`WakerSet::register`] overflows its cap and
/// self-wakes the caller instead of allocating another slot.
pub const OVERFLOW_TOKEN: u64 = u64::MAX;

/// A bounded, deduplicating set of registered [`Waker`]s that can be
/// selectively or collectively woken without losing wakeups on overflow.
pub struct WakerSet<T = ()> {
    waiters: BTreeMap<u64, (Waker, T)>,
    next_id: u64,
    max_wakers: usize,
    overflow: bool,
}

impl Default for WakerSet {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> WakerSet<T> {
    /// Creates a new, empty waker set capped at [`DEFAULT_MAX_WAKERS`].
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_WAKERS)
    }

    /// Creates a new, empty waker set capped at `max_wakers` distinct entries.
    pub fn with_capacity(max_wakers: usize) -> Self {
        Self {
            waiters: BTreeMap::new(),
            next_id: 0,
            max_wakers,
            overflow: false,
        }
    }

    /// Creates a new, empty waker set without an entry cap for subsystems
    /// whose waiters carry unique per-waiter state (such as futex wait cells)
    /// that cannot be coalesced or re-polled on overflow.
    pub fn unbounded() -> Self {
        Self::with_capacity(usize::MAX)
    }

    fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;

        // Skip `OVERFLOW_TOKEN` and wrap cleanly to avoid overflow panics.
        let next = self.next_id.wrapping_add(1);
        self.next_id = if next == OVERFLOW_TOKEN { 0 } else { next };

        id
    }

    /// Returns the configured distinct-waker capacity limit.
    pub fn max_wakers(&self) -> usize {
        self.max_wakers
    }

    /// Returns `true` if at least one distinct waiter overflowed the cap since
    /// the last drain/broadcast wakeup.
    pub fn is_overflowed(&self) -> bool {
        self.overflow
    }

    /// Returns `true` if the given token is still registered in the set.
    pub fn contains_token(&self, token: u64) -> bool {
        token != OVERFLOW_TOKEN && self.waiters.contains_key(&token)
    }

    /// Removes a waker using its token and returns it so callers can drop it
    /// after releasing any enclosing spinlock.
    pub fn take_token(&mut self, token: u64) -> Option<(Waker, T)> {
        if token == OVERFLOW_TOKEN {
            return None;
        }
        self.waiters.remove(&token)
    }

    /// Removes and returns all registered wakers so callers can wake or drop
    /// them after releasing any enclosing spinlock.
    pub fn take_all(&mut self) -> BTreeMap<u64, (Waker, T)> {
        self.overflow = false;
        core::mem::take(&mut self.waiters)
    }

    /// Removes a waker using its token.
    pub fn remove(&mut self, token: u64) {
        if token != OVERFLOW_TOKEN {
            self.waiters.remove(&token);
        }
    }

    /// Wakes one waiting task, if any. When the set previously overflowed,
    /// drains and wakes all registered waiters to prevent lost wakeups.
    ///
    /// Returns `true` if at least one waiter was awoken (or overflowed),
    /// `false` otherwise.
    pub fn wake_one(&mut self) -> bool {
        if self.overflow {
            self.overflow = false;
            let drained = core::mem::take(&mut self.waiters);
            for (_, waker) in drained {
                waker.0.wake();
            }
            return true;
        }
        if let Some((_, waker)) = self.waiters.pop_first() {
            waker.0.wake();
            true
        } else {
            false
        }
    }

    /// Wakes all waiting tasks and clears the overflow flag.
    pub fn wake_all(&mut self) {
        self.overflow = false;
        for (_, waker) in core::mem::take(&mut self.waiters) {
            waker.0.wake();
        }
    }

    /// Apply `predicate` to wakers in the set. For the first element where
    /// `predicate` returns `true`, `wake()` is called and this function returns
    /// `true`. If `predicate` doesn't match any wakers, `false` is returned.
    pub fn wake_if(&mut self, predicate: impl Fn(&T) -> bool) -> bool {
        if let Some(key) = self
            .waiters
            .iter()
            .find(|(_, (_, data))| predicate(data))
            .map(|(key, _)| *key)
        {
            self.waiters.remove(&key).unwrap().0.wake();

            true
        } else {
            false
        }
    }

    /// Removes and returns the first (lowest-token, i.e. FIFO) entry whose
    /// data matches `predicate`, without waking it.
    pub fn take_if(&mut self, predicate: impl Fn(&T) -> bool) -> Option<(Waker, T)> {
        let key = self
            .waiters
            .iter()
            .find(|(_, (_, data))| predicate(data))
            .map(|(key, _)| *key)?;

        self.waiters.remove(&key)
    }

    /// Removes and returns the first (lowest-token, i.e. FIFO) entry, without
    /// waking it.
    pub fn take_first(&mut self) -> Option<(Waker, T)> {
        self.waiters.pop_first().map(|(_, entry)| entry)
    }

    /// Returns `true` if no wakers are registered.
    pub fn is_empty(&self) -> bool {
        self.waiters.is_empty()
    }

    /// Number of registered wakers.
    pub fn len(&self) -> usize {
        self.waiters.len()
    }

    /// Registers a waker together with associated data, returning its token.
    pub fn register_with_data(&mut self, waker: &Waker, data: T) -> u64 {
        self.insert(waker.clone(), data)
    }

    /// Inserts an already-owned waker with associated data, returning its
    /// token.
    pub fn insert(&mut self, waker: Waker, data: T) -> u64 {
        let id = self.allocate_id();

        self.waiters.insert(id, (waker, data));

        id
    }
}

impl WakerSet<()> {
    /// Attempts to register `waker` with [`Waker::will_wake`] deduplication
    /// and strict bounding at `max_wakers`.
    ///
    /// Returns `Some(token)` if `waker` matched an existing entry or was
    /// inserted within capacity. Returns `None` without allocating if the
    /// set is full of distinct wakers; in that case the overflow flag is set
    /// and the caller MUST wake `waker` after releasing any enclosing lock.
    pub fn register_bounded(&mut self, waker: &Waker) -> Option<u64> {
        if let Some((&id, _)) = self
            .waiters
            .iter()
            .find(|(_, (existing, ()))| existing.will_wake(waker))
        {
            return Some(id);
        }
        if self.waiters.len() >= self.max_wakers {
            self.overflow = true;
            return None;
        }
        Some(self.insert(waker.clone(), ()))
    }

    /// Updates `existing_token` in place if it is still registered and
    /// `waker` has changed, otherwise delegates to [`Self::register_bounded`].
    pub fn refresh_or_register(&mut self, existing_token: u64, waker: &Waker) -> Option<u64> {
        if existing_token != OVERFLOW_TOKEN
            && let Some((existing, ())) = self.waiters.get_mut(&existing_token)
        {
            if !existing.will_wake(waker) {
                *existing = waker.clone();
            }
            return Some(existing_token);
        }
        self.register_bounded(waker)
    }

    /// Registers a waker with [`Waker::will_wake`] deduplication and bounded
    /// capacity. When full of distinct wakers, sets the overflow flag,
    /// self-wakes `waker` to prevent a lost wakeup, and returns
    /// [`OVERFLOW_TOKEN`].
    pub fn register(&mut self, waker: &Waker) -> u64 {
        if let Some(id) = self.register_bounded(waker) {
            id
        } else {
            waker.wake_by_ref();
            OVERFLOW_TOKEN
        }
    }
}

/// A future that waits until a condition on a shared state is met.
///
/// This future is designed to work with a state `T` protected by a
/// `SpinLockIrq`, where `T` contains one or more `WakerSet`s.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct WaitUntil<C, T, F, G, R>
where
    C: CpuOps,
    F: FnMut(&mut T) -> Option<R>,
    G: FnMut(&mut T) -> &mut WakerSet,
{
    lock: Arc<SpinLockIrq<T, C>>,
    get_waker_set: G,
    predicate: F,
    token: Option<u64>,
}

/// Creates a future that waits on a specific `WakerSet` within a shared,
/// locked state `T` until a condition is met.
pub fn wait_until<C, T, F, G, R>(
    lock: Arc<SpinLockIrq<T, C>>,
    get_waker_set: G,
    predicate: F,
) -> WaitUntil<C, T, F, G, R>
where
    C: CpuOps,
    F: FnMut(&mut T) -> Option<R>,
    G: FnMut(&mut T) -> &mut WakerSet,
{
    WaitUntil {
        lock,
        get_waker_set,
        predicate,
        token: None,
    }
}

impl<C, T, F, G, R> Future for WaitUntil<C, T, F, G, R>
where
    C: CpuOps,
    F: FnMut(&mut T) -> Option<R>,
    G: FnMut(&mut T) -> &mut WakerSet,
{
    type Output = R;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: No field of `WaitUntil` is structurally pinned or moved out
        // of `self` during `poll`.
        let this = unsafe { self.get_unchecked_mut() };

        let mut inner = this.lock.lock_save_irq();

        // Check the condition first.
        if let Some(result) = (this.predicate)(&mut inner) {
            let removed = this
                .token
                .take()
                .and_then(|id| (this.get_waker_set)(&mut inner).take_token(id));
            drop(inner);
            drop(removed);
            return Poll::Ready(result);
        }

        // Re-register if we have no token OR if a prior `wake_all()`/`wake_one()`
        // consumed our entry from the set while the predicate was still `None`
        // (spurious/shared-condvar wakeup). Reuse our slot in place when still
        // present and self-wake outside the lock if the set is saturated.
        let waker_set = (this.get_waker_set)(&mut inner);
        let overflow = match this.token {
            Some(old_id) => match waker_set.refresh_or_register(old_id, cx.waker()) {
                Some(new_id) => {
                    this.token = Some(new_id);
                    false
                }
                None => {
                    this.token = None;
                    true
                }
            },
            None => match waker_set.register_bounded(cx.waker()) {
                Some(new_id) => {
                    this.token = Some(new_id);
                    false
                }
                None => true,
            },
        };
        drop(inner);
        if overflow {
            cx.waker().wake_by_ref();
        }

        Poll::Pending
    }
}

impl<C, T, F, G, R> Drop for WaitUntil<C, T, F, G, R>
where
    C: CpuOps,
    F: FnMut(&mut T) -> Option<R>,
    G: FnMut(&mut T) -> &mut WakerSet,
{
    fn drop(&mut self) {
        // If we have a token, it means we're registered in the waker set.
        // Remove it under the lock, then drop the waker after releasing the lock
        // so dropping the last task `Arc` cannot re-enter the same spinlock.
        if let Some(token) = self.token {
            let removed = {
                let mut inner = self.lock.lock_save_irq();
                let waker_set = (self.get_waker_set)(&mut inner);
                waker_set.take_token(token)
            };
            drop(removed);
        }
    }
}

#[cfg(test)]
mod waker_set_tests {
    use super::*;

    fn set_with_data(data: &[u32]) -> WakerSet<u32> {
        let mut set = WakerSet::new();
        for &d in data {
            set.insert(Waker::noop().clone(), d);
        }
        set
    }

    #[test]
    fn take_if_removes_first_match_in_fifo_order() {
        let mut set = set_with_data(&[0b01, 0b10, 0b11]);

        let (_, data) = set.take_if(|d| d & 0b10 != 0).unwrap();
        assert_eq!(data, 0b10);

        let (_, data) = set.take_if(|d| d & 0b10 != 0).unwrap();
        assert_eq!(data, 0b11);

        assert!(set.take_if(|d| d & 0b10 != 0).is_none());
        assert!(!set.is_empty());
    }

    #[test]
    fn take_first_is_fifo() {
        let mut set = set_with_data(&[1, 2, 3]);

        assert_eq!(set.take_first().unwrap().1, 1);
        assert_eq!(set.take_first().unwrap().1, 2);
        assert_eq!(set.take_first().unwrap().1, 3);
        assert!(set.take_first().is_none());
        assert!(set.is_empty());
    }

    #[test]
    fn insert_then_remove_by_token() {
        let mut set = WakerSet::new();
        let token = set.insert(Waker::noop().clone(), 7u32);

        assert!(set.contains_token(token));
        set.remove(token);
        assert!(set.is_empty());
    }

    fn counting_waker(counter: Arc<core::sync::atomic::AtomicUsize>) -> Waker {
        use core::task::{RawWaker, RawWakerVTable};
        unsafe fn clone(p: *const ()) -> RawWaker {
            // SAFETY: `p` originates from `Arc::into_raw` for `AtomicUsize`.
            let arc = unsafe { Arc::from_raw(p as *const core::sync::atomic::AtomicUsize) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
        }
        unsafe fn wake(p: *const ()) {
            // SAFETY: `p` originates from `Arc::into_raw` and is consumed once.
            let arc = unsafe { Arc::from_raw(p as *const core::sync::atomic::AtomicUsize) };
            arc.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        }
        unsafe fn wake_by_ref(p: *const ()) {
            // SAFETY: `p` remains owned by the caller.
            let r = unsafe { &*(p as *const core::sync::atomic::AtomicUsize) };
            r.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        }
        unsafe fn drop_waker(p: *const ()) {
            // SAFETY: `p` originates from `Arc::into_raw` and is dropped once.
            let _ = unsafe { Arc::from_raw(p as *const core::sync::atomic::AtomicUsize) };
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_waker);
        let raw = RawWaker::new(Arc::into_raw(counter) as *const (), &VTABLE);
        // SAFETY: `VTABLE` upholds all `RawWaker` ownership contracts.
        unsafe { Waker::from_raw(raw) }
    }

    #[test]
    fn repeated_poll_deduplicates_and_stays_strictly_bounded() {
        let mut set = WakerSet::new();
        let c = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let w = counting_waker(c.clone());
        let first = set.register(&w);
        // Simulate 120_000 repeated epoll_pwait polls from the same task (bounded under Miri interpreter).
        #[cfg(not(miri))]
        const POLL_ITERS: usize = 120_000;
        #[cfg(miri)]
        const POLL_ITERS: usize = 256;
        for _ in 0..POLL_ITERS {
            let tok = set.register(&w);
            assert_eq!(tok, first);
            assert_eq!(set.len(), 1);
        }
        assert!(!set.is_overflowed());
        assert_eq!(c.load(core::sync::atomic::Ordering::SeqCst), 0);
        set.wake_all();
        assert_eq!(c.load(core::sync::atomic::Ordering::SeqCst), 1);
        assert!(set.is_empty());
    }

    #[test]
    fn overflow_caps_memory_and_never_loses_wakeup() {
        let mut set = WakerSet::with_capacity(2);
        let c1 = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let c2 = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let c3 = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let w1 = counting_waker(c1.clone());
        let w2 = counting_waker(c2.clone());
        let w3 = counting_waker(c3.clone());

        assert_ne!(set.register(&w1), OVERFLOW_TOKEN);
        assert_ne!(set.register(&w2), OVERFLOW_TOKEN);
        assert_eq!(set.len(), 2);

        // Distinct third waiter must NOT grow the set and MUST self-wake.
        assert_eq!(set.register(&w3), OVERFLOW_TOKEN);
        assert_eq!(set.len(), 2);
        assert!(set.is_overflowed());
        assert_eq!(c3.load(core::sync::atomic::Ordering::SeqCst), 1);

        // `wake_one` after overflow drains ALL registered waiters and clears flag.
        assert!(set.wake_one());
        assert!(!set.is_overflowed());
        assert!(set.is_empty());
        assert_eq!(c1.load(core::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(c2.load(core::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn overflow_token_is_ignored_by_lookup_and_removal() {
        let mut set: WakerSet = WakerSet::with_capacity(1);
        assert!(!set.contains_token(OVERFLOW_TOKEN));
        assert!(set.take_token(OVERFLOW_TOKEN).is_none());
        set.remove(OVERFLOW_TOKEN);
    }
}

#[cfg(test)]
mod wait_until_tests {
    use super::*;
    use elysia_core::test::MockCpuOps; // Adjust paths
    use std::sync::Arc;
    use std::time::Duration;

    struct SharedState {
        condition_met: bool,
        waker_set: WakerSet,
    }

    #[tokio::test]
    async fn wait_until_completes_when_condition_is_met() {
        let initial_state = SharedState {
            condition_met: false,
            waker_set: WakerSet::new(),
        };

        let lock = Arc::new(SpinLockIrq::<_, MockCpuOps>::new(initial_state));
        let lock_clone = lock.clone();

        let wait_future = wait_until(
            lock.clone(),
            |state| &mut state.waker_set,
            |state| {
                if state.condition_met { Some(()) } else { None }
            },
        );

        let handle = tokio::spawn(wait_future);

        // Give the future a chance to run and register its waker.
        tokio::time::sleep(Duration::from_millis(10)).await;

        // The future should not have completed yet.
        assert!(!handle.is_finished());

        // Now, meet the condition and wake the task.
        {
            let mut state = lock_clone.lock_save_irq();
            state.condition_met = true;
            state.waker_set.wake_one();
        }

        // The future should now complete.
        let result = tokio::time::timeout(Duration::from_millis(50), handle).await;
        assert!(result.is_ok(), "Future timed out");
    }

    #[tokio::test]
    async fn wait_until_drop_removes_waker() {
        let initial_state = SharedState {
            condition_met: false,
            waker_set: WakerSet::new(),
        };
        let lock = Arc::new(SpinLockIrq::<_, MockCpuOps>::new(initial_state));
        let lock_clone = lock.clone();

        let wait_future = wait_until(
            lock.clone(),
            |state| &mut state.waker_set,
            |state| if state.condition_met { Some(()) } else { None },
        );

        let handle = tokio::spawn(async {
            // Poll the future once to register the waker, then drop it.
            let _ = tokio::time::timeout(Duration::from_millis(1), wait_future).await;
        });

        // Wait for the spawned task to complete.
        handle.await.unwrap();

        // Check that the waker has been removed from the waker set.
        let state = lock_clone.lock_save_irq();
        assert!(state.waker_set.waiters.is_empty());
    }

    #[tokio::test]
    async fn wait_until_reregisters_after_spurious_wake_all() {
        let initial_state = SharedState {
            condition_met: false,
            waker_set: WakerSet::new(),
        };
        let lock = Arc::new(SpinLockIrq::<_, MockCpuOps>::new(initial_state));
        let lock_clone = lock.clone();

        let handle = tokio::spawn(wait_until(
            lock.clone(),
            |state| &mut state.waker_set,
            |state| if state.condition_met { Some(()) } else { None },
        ));

        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!handle.is_finished());

        // Trigger a spurious wake_all() while `condition_met` is still false;
        // the waiter's waker is drained from the set and MUST be re-registered
        // on the subsequent Poll::Pending cycle.
        lock_clone.lock_save_irq().waker_set.wake_all();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!handle.is_finished());
        assert_eq!(lock_clone.lock_save_irq().waker_set.len(), 1);

        {
            let mut state = lock_clone.lock_save_irq();
            state.condition_met = true;
            state.waker_set.wake_all();
        }

        let result = tokio::time::timeout(Duration::from_millis(50), handle).await;
        assert!(result.is_ok(), "Waiter stranded after spurious wake_all");
    }

    #[test]
    fn waker_token_guard_clears_on_replace_and_drop() {
        let queue = SpinLockIrq::<_, MockCpuOps>::new(WakerSet::new());
        let waker = Waker::noop();

        {
            let mut guard = WakerTokenGuard::new(&queue);
            guard.replace(waker);
            assert_eq!(queue.lock_save_irq().len(), 1);

            guard.replace(waker);
            assert_eq!(queue.lock_save_irq().len(), 1);
        }
        assert_eq!(queue.lock_save_irq().len(), 0);

        let mut guard = WakerTokenGuard::new(&queue);
        guard.replace(waker);
        assert_eq!(queue.lock_save_irq().len(), 1);
        guard.clear();
        assert_eq!(queue.lock_save_irq().len(), 0);
        guard.clear();
        assert_eq!(queue.lock_save_irq().len(), 0);
    }
}
