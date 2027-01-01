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
    granted_to: Option<u64>,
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
        let can_acquire = !self.is_locked
            && match self.granted_to {
                None => self.waiters.is_empty(),
                Some(granted) => *waiter_id == Some(granted),
            };
        if can_acquire {
            self.is_locked = true;
            self.granted_to = None;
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
        if self.granted_to == Some(id) {
            if let Some((next_id, next_waker)) = self.waiters.pop_front() {
                self.granted_to = Some(next_id);
                CancelAction::Wake(next_waker)
            } else {
                self.granted_to = None;
                CancelAction::None
            }
        } else if let Some(pos) = self.waiters.iter().position(|(wid, _)| *wid == id) {
            match self.waiters.remove(pos) {
                Some((_, w)) => CancelAction::Drop(w),
                None => CancelAction::None,
            }
        } else {
            CancelAction::None
        }
    }

    fn unlock(&mut self) -> Option<Waker> {
        self.is_locked = false;
        if let Some((next_id, next_waker)) = self.waiters.pop_front() {
            self.granted_to = Some(next_id);
            Some(next_waker)
        } else {
            self.granted_to = None;
            None
        }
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
                granted_to: None,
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
                granted_to: None,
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
