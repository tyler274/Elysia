//! Async-aware mutual-exclusion lock.

use crate::sync_prim::UnsafeCell;
use alloc::collections::VecDeque;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use elysia_core::CpuOps;

use super::spinlock::SpinLockIrq;

struct MutexState {
    is_locked: bool,
    waiters: VecDeque<(u64, Waker)>,
    next_waiter_id: u64,
}

enum CancelAction {
    None,
    Drop(Waker),
    Wake(Waker),
}

impl MutexState {
    fn poll_lock(&mut self, waiter_id: &mut Option<u64>, waker: &Waker) -> (bool, Option<Waker>) {
        if !self.is_locked {
            self.is_locked = true;
            let removed = if let Some(id) = waiter_id.take()
                && let Some(pos) = self.waiters.iter().position(|(wid, _)| *wid == id)
            {
                self.waiters.remove(pos).map(|(_, w)| w)
            } else {
                None
            };
            (true, removed)
        } else {
            let displaced = if let Some(id) = *waiter_id
                && let Some((_, existing)) = self.waiters.iter_mut().find(|(wid, _)| *wid == id)
            {
                if !existing.will_wake(waker) {
                    Some(core::mem::replace(existing, waker.clone()))
                } else {
                    None
                }
            } else {
                let id = self.next_waiter_id;
                self.next_waiter_id = self.next_waiter_id.wrapping_add(1);
                self.waiters.push_back((id, waker.clone()));
                *waiter_id = Some(id);
                None
            };
            (false, displaced)
        }
    }

    fn cancel_waiter(&mut self, waiter_id: &mut Option<u64>) -> CancelAction {
        let Some(id) = waiter_id.take() else {
            return CancelAction::None;
        };
        if let Some(pos) = self.waiters.iter().position(|(wid, _)| *wid == id) {
            match self.waiters.remove(pos) {
                Some((_, w)) => CancelAction::Drop(w),
                None => CancelAction::None,
            }
        } else if !self.is_locked
            && let Some((_, next_waker)) = self.waiters.pop_front()
        {
            CancelAction::Wake(next_waker)
        } else {
            CancelAction::None
        }
    }

    fn unlock(&mut self) -> Option<Waker> {
        self.is_locked = false;
        self.waiters.pop_front().map(|(_, next_waker)| next_waker)
    }
}

fn finish_cancel(action: CancelAction) {
    match action {
        CancelAction::None => {}
        CancelAction::Drop(waker) => drop(waker),
        CancelAction::Wake(waker) => waker.wake(),
    }
}

/// An asynchronous, mutex primitive.
///
/// This mutex can be used to protect shared data across asynchronous tasks.
/// `lock()` returns a future that resolves to a guard. When the guard is
/// dropped, the lock is released.
pub struct Mutex<T: ?Sized, CPU: CpuOps> {
    state: SpinLockIrq<MutexState, CPU>,
    data: UnsafeCell<T>,
}

/// A guard that provides exclusive access to the data in an `AsyncMutex`.
///
/// When an `AsyncMutexGuard` is dropped, it automatically releases the lock and
/// wakes up the next task.
#[must_use = "if unused, the Mutex will immediately unlock"]
pub struct AsyncMutexGuard<'a, T: ?Sized, CPU: CpuOps> {
    mutex: &'a Mutex<T, CPU>,
}

/// A future that resolves to an `AsyncMutexGuard` when the lock is acquired.
pub struct MutexGuardFuture<'a, T: ?Sized, CPU: CpuOps> {
    mutex: &'a Mutex<T, CPU>,
    waiter_id: Option<u64>,
}

impl<T, CPU: CpuOps> Mutex<T, CPU> {
    /// Creates a new asynchronous mutex in an unlocked state.
    #[cfg(not(loom))]
    pub const fn new(data: T) -> Self {
        Self {
            state: SpinLockIrq::new(MutexState {
                is_locked: false,
                waiters: VecDeque::new(),
                next_waiter_id: 0,
            }),
            data: UnsafeCell::new(data),
        }
    }

    /// Creates a new asynchronous mutex in an unlocked state (non-`const` under `cfg(loom)`).
    #[cfg(loom)]
    pub fn new(data: T) -> Self {
        Self {
            state: SpinLockIrq::new(MutexState {
                is_locked: false,
                waiters: VecDeque::new(),
                next_waiter_id: 0,
            }),
            data: UnsafeCell::new(data),
        }
    }

    /// Consumes the mutex, returning the underlying data.
    ///
    /// This is safe because consuming `self` guarantees no other code can
    /// access the mutex.
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized, CPU: CpuOps> Mutex<T, CPU> {
    /// Acquires the mutex lock.
    ///
    /// Returns a future that resolves to a lock guard. The returned future must
    /// be `.await`ed to acquire the lock. The lock is released when the
    /// returned `AsyncMutexGuard` is dropped.
    pub fn lock(&self) -> MutexGuardFuture<'_, T, CPU> {
        MutexGuardFuture {
            mutex: self,
            waiter_id: None,
        }
    }

    /// Returns a mutable reference to the underlying data.
    ///
    /// Since this call borrows the `Mutex` mutably, no actual locking needs to
    /// take place - the mutable borrow statically guarantees that no other
    /// references to the `Mutex` exist.
    pub fn get_mut(&mut self) -> &mut T {
        // SAFETY: We can grant mutable access to the data because `&mut self`
        // guarantees that no other threads are concurrently accessing the
        // mutex. No other code can call `.lock()` because we hold the unique
        // mutable reference. Thus, we can safely bypass the lock.
        self.data.with_mut(|ptr| unsafe { &mut *ptr })
    }
}

impl<'a, T: ?Sized, CPU: CpuOps> Future for MutexGuardFuture<'a, T, CPU> {
    type Output = AsyncMutexGuard<'a, T, CPU>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Drop any displaced/removed waker strictly after releasing the spinlock:
        // dropping the last task `Arc` can drop a future referencing this same `Mutex`.
        let (acquired, old_waker) = {
            let mut state = self.mutex.state.lock_save_irq();
            state.poll_lock(&mut self.waiter_id, cx.waker())
        };
        drop(old_waker);

        if acquired {
            Poll::Ready(AsyncMutexGuard { mutex: self.mutex })
        } else {
            Poll::Pending
        }
    }
}

impl<T: ?Sized, CPU: CpuOps> Drop for MutexGuardFuture<'_, T, CPU> {
    fn drop(&mut self) {
        if self.waiter_id.is_some() {
            let action = self
                .mutex
                .state
                .lock_save_irq()
                .cancel_waiter(&mut self.waiter_id);
            finish_cancel(action);
        }
    }
}

impl<T: ?Sized, CPU: CpuOps> Drop for AsyncMutexGuard<'_, T, CPU> {
    fn drop(&mut self) {
        let next = self.mutex.state.lock_save_irq().unlock();
        if let Some(waker) = next {
            waker.wake();
        }
    }
}

impl<T: ?Sized, CPU: CpuOps> Deref for AsyncMutexGuard<'_, T, CPU> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: This is safe because the existence of this guard guarantees
        // we have exclusive access to the data.
        self.mutex.data.with(|ptr| unsafe { &*ptr })
    }
}

impl<T: ?Sized, CPU: CpuOps> DerefMut for AsyncMutexGuard<'_, T, CPU> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: The existence of this guard guarantees exclusive access to
        // `self.mutex.data`, and `&mut self` prevents aliasing borrows.
        self.mutex.data.with_mut(|ptr| unsafe { &mut *ptr })
    }
}

// SAFETY: `Mutex<T, CPU>` provides exclusive access to `T` via `Acquire`/`Release`
// locking, so moving it across threads is sound whenever `T: Send`.
unsafe impl<T: ?Sized + Send, CPU: CpuOps> Send for Mutex<T, CPU> {}
// SAFETY: Shared references only access `T` while holding the mutex, so `T` is
// never concurrently accessed or aliased; `T: Send` suffices for moving `T`
// across threads through the lock.
unsafe impl<T: ?Sized + Send, CPU: CpuOps> Sync for Mutex<T, CPU> {}

impl<CPU: CpuOps> Mutex<(), CPU> {
    /// Acquires the mutex lock without caring about the data.
    pub(crate) fn acquire(&self) -> MutexAcquireFuture<'_, CPU> {
        MutexAcquireFuture {
            mutex: self,
            waiter_id: None,
        }
    }

    /// Releases the mutex lock without caring about the data.
    ///
    /// # Safety
    /// The caller must ensure that they have previously called [`Self::acquire()`].
    pub(crate) unsafe fn release(&self) {
        let next = self.state.lock_save_irq().unlock();
        if let Some(waker) = next {
            waker.wake();
        }
    }
}

/// A future that resolves to a locked mutex
pub struct MutexAcquireFuture<'a, CPU: CpuOps> {
    mutex: &'a Mutex<(), CPU>,
    waiter_id: Option<u64>,
}

impl<CPU: CpuOps> Future for MutexAcquireFuture<'_, CPU> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (acquired, old_waker) = {
            let mut state = self.mutex.state.lock_save_irq();
            state.poll_lock(&mut self.waiter_id, cx.waker())
        };
        drop(old_waker);

        if acquired {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl<CPU: CpuOps> Drop for MutexAcquireFuture<'_, CPU> {
    fn drop(&mut self) {
        if self.waiter_id.is_some() {
            let action = self
                .mutex
                .state
                .lock_save_irq()
                .cancel_waiter(&mut self.waiter_id);
            finish_cancel(action);
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::rc::Rc;
    use core::pin::pin;
    use core::task::{RawWaker, RawWakerVTable};
    use elysia_core::test::MockCpuOps;
    use std::cell::RefCell;

    type TestMutex = Mutex<usize, MockCpuOps>;

    struct ReentrantPayload {
        fut: RefCell<Option<MutexGuardFuture<'static, usize, MockCpuOps>>>,
        dropped_waiter: core::sync::atomic::AtomicBool,
    }

    // SAFETY: `REENTRANT_VTABLE` clone contract; `data` is a live `Rc<ReentrantPayload>` raw pointer.
    unsafe fn reentrant_clone(data: *const ()) -> RawWaker {
        // SAFETY: `data` points to a live `Rc<ReentrantPayload>` allocation.
        unsafe { Rc::increment_strong_count(data.cast::<ReentrantPayload>()) };
        RawWaker::new(data, &REENTRANT_VTABLE)
    }

    // SAFETY: `REENTRANT_VTABLE` wake_by_ref contract; intentional no-op that never dereferences `data`.
    unsafe fn reentrant_wake_by_ref(_data: *const ()) {}

    // SAFETY: `REENTRANT_VTABLE` drop contract; consumes the owning `Rc<ReentrantPayload>` reference once.
    unsafe fn reentrant_drop(data: *const ()) {
        // SAFETY: Consumes the strong reference owned by this `RawWaker`.
        let payload = unsafe { Rc::from_raw(data.cast::<ReentrantPayload>()) };
        payload
            .dropped_waiter
            .store(true, core::sync::atomic::Ordering::Release);
        // Dropping `fut` re-enters `Mutex::state.lock_save_irq()` on the same
        // mutex; this deadlocks if the waker was woken or dropped under the lock.
        drop(payload.fut.borrow_mut().take());
    }

    // SAFETY: `REENTRANT_VTABLE` wake contract; delegates ownership consumption to `reentrant_drop`.
    unsafe fn reentrant_wake(data: *const ()) {
        // SAFETY: Mirrors `Waker::wake` consuming ownership via `drop`.
        unsafe { reentrant_drop(data) };
    }

    static REENTRANT_VTABLE: RawWakerVTable = RawWakerVTable::new(
        reentrant_clone,
        reentrant_wake,
        reentrant_wake_by_ref,
        reentrant_drop,
    );

    fn reentrant_waker(payload: Rc<ReentrantPayload>) -> Waker {
        let raw = RawWaker::new(Rc::into_raw(payload).cast(), &REENTRANT_VTABLE);
        // SAFETY: All four vtable functions preserve `Rc<ReentrantPayload>` ownership.
        unsafe { Waker::from_raw(raw) }
    }

    #[test]
    fn unlock_drops_reentrant_waker_outside_spinlock() {
        let mutex_ptr = Box::into_raw(Box::new(Mutex::new(0)));
        // SAFETY: `mutex_ptr` stays valid until all futures/guards/payloads are dropped below.
        let mutex: &'static TestMutex = unsafe { &*mutex_ptr };
        {
            let mut lock1 = pin!(mutex.lock());
            let Poll::Ready(guard) = lock1.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("first lock should acquire immediately");
            };

            // Queue a waiter whose waker drop re-enters the same mutex's `cancel_waiter`.
            let payload = Rc::new(ReentrantPayload {
                fut: RefCell::new(None),
                dropped_waiter: core::sync::atomic::AtomicBool::new(false),
            });
            let mut reentrant_fut = mutex.lock();
            let waker = reentrant_waker(Rc::clone(&payload));
            let mut cx = Context::from_waker(&waker);
            assert!(matches!(
                Pin::new(&mut reentrant_fut).poll(&mut cx),
                Poll::Pending
            ));
            drop(waker);
            *payload.fut.borrow_mut() = Some(reentrant_fut);

            // Unlock pops and wakes `payload`; dropping its last ref cancels the future.
            drop(guard);
            assert!(
                payload
                    .dropped_waiter
                    .load(core::sync::atomic::Ordering::Acquire)
            );

            let mut lock2 = pin!(mutex.lock());
            assert!(matches!(
                lock2.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(_)
            ));
        }
        // SAFETY: All references and futures borrowing `mutex` have been dropped.
        unsafe { drop(Box::from_raw(mutex_ptr)) };
    }

    #[test]
    fn cancel_waiter_drops_and_wakes_outside_spinlock() {
        let mutex_ptr = Box::into_raw(Box::new(Mutex::new(0)));
        // SAFETY: `mutex_ptr` stays valid until all futures/guards/payloads are dropped below.
        let mutex: &'static TestMutex = unsafe { &*mutex_ptr };
        {
            let mut lock1 = pin!(mutex.lock());
            let Poll::Ready(guard) = lock1.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("first lock should acquire immediately");
            };

            // Register waiter A whose waker drop cancels another waiter B on the same mutex.
            let payload_a = Rc::new(ReentrantPayload {
                fut: RefCell::new(None),
                dropped_waiter: core::sync::atomic::AtomicBool::new(false),
            });
            let mut fut_b = mutex.lock();
            assert!(matches!(
                Pin::new(&mut fut_b).poll(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            ));
            *payload_a.fut.borrow_mut() = Some(fut_b);

            let mut fut_a = mutex.lock();
            let waker_a = reentrant_waker(Rc::clone(&payload_a));
            assert!(matches!(
                Pin::new(&mut fut_a).poll(&mut Context::from_waker(&waker_a)),
                Poll::Pending
            ));
            drop(waker_a);

            // Cancelling `fut_a` drops `payload_a`'s waker, which cancels `fut_b`.
            drop(fut_a);
            assert!(
                payload_a
                    .dropped_waiter
                    .load(core::sync::atomic::Ordering::Acquire)
            );

            drop(guard);
            let mut lock2 = pin!(mutex.lock());
            assert!(matches!(
                lock2.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(_)
            ));
        }
        // SAFETY: All references and futures borrowing `mutex` have been dropped.
        unsafe { drop(Box::from_raw(mutex_ptr)) };
    }

    #[test]
    fn poll_lock_replaces_waker_outside_spinlock() {
        let mutex_ptr = Box::into_raw(Box::new(Mutex::new(0)));
        // SAFETY: `mutex_ptr` stays valid until all futures/guards/payloads are dropped below.
        let mutex: &'static TestMutex = unsafe { &*mutex_ptr };
        {
            let mut lock1 = pin!(mutex.lock());
            let Poll::Ready(guard) = lock1.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("first lock should acquire immediately");
            };

            let payload = Rc::new(ReentrantPayload {
                fut: RefCell::new(None),
                dropped_waiter: core::sync::atomic::AtomicBool::new(false),
            });
            let mut fut_other = mutex.lock();
            assert!(matches!(
                Pin::new(&mut fut_other).poll(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            ));
            *payload.fut.borrow_mut() = Some(fut_other);

            let mut fut_repolled = mutex.lock();
            let waker = reentrant_waker(Rc::clone(&payload));
            assert!(matches!(
                Pin::new(&mut fut_repolled).poll(&mut Context::from_waker(&waker)),
                Poll::Pending
            ));
            drop(waker);
            // Repoll with a distinct waker (`Waker::noop`) so the old re-entrant waker is displaced.
            assert!(matches!(
                Pin::new(&mut fut_repolled).poll(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            ));
            assert!(
                payload
                    .dropped_waiter
                    .load(core::sync::atomic::Ordering::Acquire)
            );

            drop(fut_repolled);
            drop(guard);
        }
        // SAFETY: All references and futures borrowing `mutex` have been dropped.
        unsafe { drop(Box::from_raw(mutex_ptr)) };
    }
}
