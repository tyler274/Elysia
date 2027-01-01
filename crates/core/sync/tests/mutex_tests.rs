//! Unit tests for `sync::mutex::Mutex` (relocated from `src/mutex.rs`).

#![cfg(not(loom))]

use core::future::Future;
use core::pin::Pin;
use core::pin::pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use elysia_core::test::MockCpuOps;
use std::boxed::Box;
use std::cell::RefCell;
use std::rc::Rc;
use sync::mutex::{Mutex, MutexGuardFuture};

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

#[test]
fn fifo_handoff_blocks_barging_and_preserves_order() {
    let mutex: TestMutex = Mutex::new(0);
    let mut cx = Context::from_waker(Waker::noop());

    let mut holder = pin!(mutex.lock());
    let Poll::Ready(g0) = holder.as_mut().poll(&mut cx) else {
        panic!("holder must acquire immediately");
    };

    let mut w1 = pin!(mutex.lock());
    let mut w2 = pin!(mutex.lock());
    assert!(matches!(w1.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(w2.as_mut().poll(&mut cx), Poll::Pending));

    // Release holder: ownership is reserved exclusively for W1.
    drop(g0);

    // Newly arriving barger must not steal the lock from W1.
    let mut barger1 = pin!(mutex.lock());
    assert!(matches!(barger1.as_mut().poll(&mut cx), Poll::Pending));
    // W2 must also wait behind W1.
    assert!(matches!(w2.as_mut().poll(&mut cx), Poll::Pending));

    let Poll::Ready(g1) = w1.as_mut().poll(&mut cx) else {
        panic!("granted waiter W1 must acquire immediately");
    };
    drop(g1);

    // Now ownership is reserved exclusively for W2; neither barger1 nor a new barger2 may barge.
    let mut barger2 = pin!(mutex.lock());
    assert!(matches!(barger1.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(barger2.as_mut().poll(&mut cx), Poll::Pending));

    let Poll::Ready(g2) = w2.as_mut().poll(&mut cx) else {
        panic!("granted waiter W2 must acquire immediately");
    };
    drop(g2);

    // Next in strict FIFO order is barger1, then barger2.
    assert!(matches!(barger2.as_mut().poll(&mut cx), Poll::Pending));
    let Poll::Ready(gb1) = barger1.as_mut().poll(&mut cx) else {
        panic!("barger1 must acquire after W2");
    };
    drop(gb1);

    let Poll::Ready(gb2) = barger2.as_mut().poll(&mut cx) else {
        panic!("barger2 must acquire last");
    };
    drop(gb2);
}

#[test]
fn cancel_granted_waiter_passes_handoff_fifo_without_barging() {
    let mutex: TestMutex = Mutex::new(0);
    let mut cx = Context::from_waker(Waker::noop());

    let mut holder = pin!(mutex.lock());
    let Poll::Ready(g0) = holder.as_mut().poll(&mut cx) else {
        panic!("holder must acquire immediately");
    };

    let mut w1 = Box::pin(mutex.lock());
    let mut w2 = pin!(mutex.lock());
    assert!(matches!(w1.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(w2.as_mut().poll(&mut cx), Poll::Pending));

    // Release holder: W1 receives the handoff token.
    drop(g0);

    let mut barger = pin!(mutex.lock());
    assert!(matches!(barger.as_mut().poll(&mut cx), Poll::Pending));

    // Cancel W1 before it polls again: handoff must pass directly to W2, not barger.
    drop(w1);
    assert!(matches!(barger.as_mut().poll(&mut cx), Poll::Pending));

    let Poll::Ready(g2) = w2.as_mut().poll(&mut cx) else {
        panic!("W2 must inherit handoff token when W1 cancels");
    };
    drop(g2);

    let Poll::Ready(gb) = barger.as_mut().poll(&mut cx) else {
        panic!("barger must acquire after W2");
    };
    drop(gb);
}
