//! Async-aware, cancellation-safe, FIFO readers-writer lock.

use super::spinlock::SpinLockIrq;
use crate::sync_prim::UnsafeCell;
use alloc::{collections::VecDeque, vec::Vec};
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use elysia_core::CpuOps;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaiterKind {
    Read,
    Write,
}

struct Waiter {
    id: u64,
    kind: WaiterKind,
    waker: Waker,
}

pub(crate) const fn rw_is_idle(ar: usize, aw: bool, gr: usize, gw: bool) -> bool {
    ar == 0 && !aw && gr == 0 && !gw
}
pub(crate) const fn rw_can_read(aw: bool, gw: bool, waiters_empty: bool) -> bool {
    !aw && !gw && waiters_empty
}
pub(crate) const fn rw_can_write(ar: usize, aw: bool, gr: usize, gw: bool, empty: bool) -> bool {
    rw_is_idle(ar, aw, gr, gw) && empty
}
#[cfg(kani)]
pub(crate) const fn rw_invariant(ar: usize, aw: bool, gr: usize, gw: bool) -> bool {
    !((aw || gw) && (ar > 0 || gr > 0)) && !(aw && gw)
}

struct RwlockState {
    active_readers: usize,
    active_writer: bool,
    granted_writer: Option<u64>,
    granted_readers: Vec<u64>,
    waiters: VecDeque<Waiter>,
    next_id: u64,
}

impl RwlockState {
    fn new() -> Self {
        Self {
            active_readers: 0,
            active_writer: false,
            granted_writer: None,
            granted_readers: Vec::new(),
            waiters: VecDeque::new(),
            next_id: 0,
        }
    }

    fn is_idle(&self) -> bool {
        rw_is_idle(
            self.active_readers,
            self.active_writer,
            self.granted_readers.len(),
            self.granted_writer.is_some(),
        )
    }

    fn enqueue(&mut self, wid: &mut Option<u64>, kind: WaiterKind, waker: &Waker) -> Option<Waker> {
        if let Some(id) = *wid
            && let Some(e) = self.waiters.iter_mut().find(|w| w.id == id)
        {
            return (!e.waker.will_wake(waker))
                .then(|| core::mem::replace(&mut e.waker, waker.clone()));
        }
        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        self.waiters.push_back(Waiter {
            id,
            kind,
            waker: waker.clone(),
        });
        *wid = Some(id);
        None
    }

    fn wake_next(&mut self) -> Vec<Waker> {
        if !self.is_idle() {
            return Vec::new();
        }
        let mut wake = Vec::new();
        match self.waiters.front().map(|w| w.kind) {
            Some(WaiterKind::Write) => {
                if let Some(w) = self.waiters.pop_front() {
                    self.granted_writer = Some(w.id);
                    wake.push(w.waker);
                }
            }
            Some(WaiterKind::Read) => {
                while self
                    .waiters
                    .front()
                    .is_some_and(|w| w.kind == WaiterKind::Read)
                {
                    if let Some(w) = self.waiters.pop_front() {
                        self.granted_readers.push(w.id);
                        wake.push(w.waker);
                    }
                }
            }
            None => {}
        }
        wake
    }

    fn poll_acq(
        &mut self,
        k: WaiterKind,
        wid: &mut Option<u64>,
        w: &Waker,
    ) -> (bool, Option<Waker>) {
        let (ar, aw, gr, gw) = (
            self.active_readers,
            self.active_writer,
            self.granted_readers.len(),
            self.granted_writer.is_some(),
        );
        match k {
            WaiterKind::Read => {
                if let Some(id) = *wid
                    && let Some(p) = self.granted_readers.iter().position(|&x| x == id)
                {
                    self.granted_readers.swap_remove(p);
                    self.active_readers = ar.checked_add(1).expect("rwlock reader overflow");
                    *wid = None;
                    return (true, None);
                }
                if rw_can_read(aw, gw, self.waiters.is_empty()) {
                    self.active_readers = ar.checked_add(1).expect("rwlock reader overflow");
                    *wid = None;
                    return (true, None);
                }
            }
            WaiterKind::Write => {
                if let Some(id) = *wid
                    && self.granted_writer == Some(id)
                {
                    self.granted_writer = None;
                    self.active_writer = true;
                    *wid = None;
                    return (true, None);
                }
                if rw_can_write(ar, aw, gr, gw, self.waiters.is_empty()) {
                    self.active_writer = true;
                    *wid = None;
                    return (true, None);
                }
            }
        }
        (false, self.enqueue(wid, k, w))
    }

    fn cancel(&mut self, wid: &mut Option<u64>) -> (Option<Waker>, Vec<Waker>) {
        let Some(id) = wid.take() else {
            return (None, Vec::new());
        };
        if self.granted_writer == Some(id) {
            self.granted_writer = None;
            return (None, self.wake_next());
        }
        if let Some(p) = self.granted_readers.iter().position(|&x| x == id) {
            self.granted_readers.swap_remove(p);
            return (None, self.wake_next());
        }
        (
            self.waiters
                .iter()
                .position(|w| w.id == id)
                .and_then(|p| self.waiters.remove(p).map(|w| w.waker)),
            Vec::new(),
        )
    }
}

fn wake_all(wakers: Vec<Waker>) {
    for w in wakers {
        w.wake();
    }
}

/// Async, cancellation-safe, FIFO readers-writer lock (no spinlock held across `.await`).
pub struct Rwlock<T: ?Sized, CPU: CpuOps> {
    state: SpinLockIrq<RwlockState, CPU>,
    data: UnsafeCell<T>,
}

/// Guard providing shared read-only access to an [`Rwlock`].
#[must_use = "if unused, the Rwlock will immediately unlock"]
pub struct AsyncRwlockReadGuard<'a, T: ?Sized, CPU: CpuOps>(&'a Rwlock<T, CPU>);

/// Guard providing exclusive write access to an [`Rwlock`].
#[must_use = "if unused, the Rwlock will immediately unlock"]
pub struct AsyncRwlockWriteGuard<'a, T: ?Sized, CPU: CpuOps>(&'a Rwlock<T, CPU>);

/// Future returned by [`Rwlock::read`]; cancels cleanly on drop.
pub struct RwlockReadFuture<'a, T: ?Sized, CPU: CpuOps> {
    rwlock: &'a Rwlock<T, CPU>,
    waiter_id: Option<u64>,
}

/// Future returned by [`Rwlock::write`]; cancels cleanly on drop.
pub struct RwlockWriteFuture<'a, T: ?Sized, CPU: CpuOps> {
    rwlock: &'a Rwlock<T, CPU>,
    waiter_id: Option<u64>,
}

impl<T, CPU: CpuOps> Rwlock<T, CPU> {
    /// Creates a new unlocked rwlock.
    pub fn new(data: T) -> Self {
        Self {
            state: SpinLockIrq::new(RwlockState::new()),
            data: UnsafeCell::new(data),
        }
    }
    /// Consumes the rwlock and returns the protected value.
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized, CPU: CpuOps> Rwlock<T, CPU> {
    /// Acquires read access asynchronously (cancellation-safe).
    pub fn read(&self) -> RwlockReadFuture<'_, T, CPU> {
        RwlockReadFuture {
            rwlock: self,
            waiter_id: None,
        }
    }
    /// Acquires exclusive write access asynchronously (cancellation-safe).
    pub fn write(&self) -> RwlockWriteFuture<'_, T, CPU> {
        RwlockWriteFuture {
            rwlock: self,
            waiter_id: None,
        }
    }
}

impl<'a, T: ?Sized, CPU: CpuOps> Future for RwlockReadFuture<'a, T, CPU> {
    type Output = AsyncRwlockReadGuard<'a, T, CPU>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (ok, old) = self.rwlock.state.lock_save_irq().poll_acq(
            WaiterKind::Read,
            &mut self.waiter_id,
            cx.waker(),
        );
        drop(old);
        if ok {
            Poll::Ready(AsyncRwlockReadGuard(self.rwlock))
        } else {
            Poll::Pending
        }
    }
}
impl<T: ?Sized, CPU: CpuOps> Drop for RwlockReadFuture<'_, T, CPU> {
    fn drop(&mut self) {
        if self.waiter_id.is_some() {
            let (d, w) = self
                .rwlock
                .state
                .lock_save_irq()
                .cancel(&mut self.waiter_id);
            drop(d);
            wake_all(w);
        }
    }
}
impl<'a, T: ?Sized, CPU: CpuOps> Future for RwlockWriteFuture<'a, T, CPU> {
    type Output = AsyncRwlockWriteGuard<'a, T, CPU>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (ok, old) = self.rwlock.state.lock_save_irq().poll_acq(
            WaiterKind::Write,
            &mut self.waiter_id,
            cx.waker(),
        );
        drop(old);
        if ok {
            Poll::Ready(AsyncRwlockWriteGuard(self.rwlock))
        } else {
            Poll::Pending
        }
    }
}
impl<T: ?Sized, CPU: CpuOps> Drop for RwlockWriteFuture<'_, T, CPU> {
    fn drop(&mut self) {
        if self.waiter_id.is_some() {
            let (d, w) = self
                .rwlock
                .state
                .lock_save_irq()
                .cancel(&mut self.waiter_id);
            drop(d);
            wake_all(w);
        }
    }
}
impl<T: ?Sized, CPU: CpuOps> Drop for AsyncRwlockReadGuard<'_, T, CPU> {
    fn drop(&mut self) {
        let wake = {
            let mut s = self.0.state.lock_save_irq();
            s.active_readers = s
                .active_readers
                .checked_sub(1)
                .expect("rwlock reader underflow");
            s.wake_next()
        };
        wake_all(wake);
    }
}
impl<T: ?Sized, CPU: CpuOps> Deref for AsyncRwlockReadGuard<'_, T, CPU> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: Active reader count > 0 and no active/granted writer exists.
        self.0.data.with(|ptr| unsafe { &*ptr })
    }
}
impl<T: ?Sized, CPU: CpuOps> Drop for AsyncRwlockWriteGuard<'_, T, CPU> {
    fn drop(&mut self) {
        let wake = {
            let mut s = self.0.state.lock_save_irq();
            assert!(s.active_writer, "rwlock writer underflow");
            s.active_writer = false;
            s.wake_next()
        };
        wake_all(wake);
    }
}
impl<T: ?Sized, CPU: CpuOps> Deref for AsyncRwlockWriteGuard<'_, T, CPU> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: Exclusive write guard guarantees zero readers or other writers.
        self.0.data.with(|ptr| unsafe { &*ptr })
    }
}
impl<T: ?Sized, CPU: CpuOps> DerefMut for AsyncRwlockWriteGuard<'_, T, CPU> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Exclusive write guard and `&mut self` prevent aliasing.
        self.0.data.with_mut(|ptr| unsafe { &mut *ptr })
    }
}

// SAFETY: Moving `Rwlock<T, CPU>` transfers exclusive ownership of `T` (`T: Send`).
unsafe impl<T: ?Sized + Send, CPU: CpuOps> Send for Rwlock<T, CPU> {}
// SAFETY: Shared access yields `&T` (`T: Sync`) and exclusive access yields `&mut T` (`T: Send`).
unsafe impl<T: ?Sized + Send + Sync, CPU: CpuOps> Sync for Rwlock<T, CPU> {}
