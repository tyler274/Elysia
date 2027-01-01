//! Cancellation, fairness, and reentrant-waker tests for `sync::rwlock::Rwlock`.

#![cfg(not(loom))]

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use elysia_core::test::MockCpuOps;
use std::sync::Arc;
use std::task::Wake;
use sync::rwlock::Rwlock;

type TestRwlock = Rwlock<usize, MockCpuOps>;

struct ReentrantWaker {
    rwlock: Arc<TestRwlock>,
    woke: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
}

impl Wake for ReentrantWaker {
    fn wake(self: Arc<Self>) {
        self.woke.store(true, Ordering::Release);
        // Re-enters `Rwlock::state.lock_save_irq()` on the same lock;
        // deadlocks immediately if `wake()` ran under the spinlock.
        let mut probe = pin!(self.rwlock.read());
        let _ = probe.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    }
}

impl Drop for ReentrantWaker {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
        // Re-enters `Rwlock::state.lock_save_irq()` on drop;
        // deadlocks immediately if dropped under the spinlock.
        let mut probe = pin!(self.rwlock.read());
        let _ = probe.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    }
}

fn make_reentrant_waker(rw: &Arc<TestRwlock>) -> (Waker, Arc<AtomicBool>, Arc<AtomicBool>) {
    let woke = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(ReentrantWaker {
        rwlock: Arc::clone(rw),
        woke: Arc::clone(&woke),
        dropped: Arc::clone(&dropped),
    }));
    (waker, woke, dropped)
}

#[test]
fn concurrent_readers_do_not_deadlock_and_block_writer() {
    let rw: TestRwlock = Rwlock::new(42);
    let mut cx = Context::from_waker(Waker::noop());

    let mut r1 = pin!(rw.read());
    let mut r2 = pin!(rw.read());
    let Poll::Ready(g1) = r1.as_mut().poll(&mut cx) else {
        panic!("first reader must acquire immediately");
    };
    let Poll::Ready(g2) = r2.as_mut().poll(&mut cx) else {
        panic!("second reader must acquire concurrently without deadlocking");
    };
    assert_eq!((*g1, *g2), (42, 42));

    let mut w = pin!(rw.write());
    assert!(w.as_mut().poll(&mut cx).is_pending());

    // New reader must queue behind the waiting writer (prevents writer starvation).
    let mut r3 = pin!(rw.read());
    assert!(r3.as_mut().poll(&mut cx).is_pending());

    drop(g1);
    assert!(w.as_mut().poll(&mut cx).is_pending());
    drop(g2);

    let Poll::Ready(mut gw) = w.as_mut().poll(&mut cx) else {
        panic!("writer must acquire after all active readers drop");
    };
    assert!(r3.as_mut().poll(&mut cx).is_pending());
    *gw = 99;
    drop(gw);

    let Poll::Ready(g3) = r3.as_mut().poll(&mut cx) else {
        panic!("queued reader must acquire after writer drops");
    };
    assert_eq!(*g3, 99);
}

#[test]
fn cancel_pending_and_granted_readers_and_writers_never_wedge() {
    let rw: TestRwlock = Rwlock::new(0);
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut w0 = pin!(rw.write());
        let Poll::Ready(mut g0) = w0.as_mut().poll(&mut cx) else {
            panic!("initial writer must acquire immediately");
        };
        *g0 = 1;

        let mut r_queued_cancel = Box::pin(rw.read());
        let mut r_granted_cancel = Box::pin(rw.read());
        let mut r_live = pin!(rw.read());
        let mut w_next = Box::pin(rw.write());
        let mut r_after = pin!(rw.read());

        assert!(r_queued_cancel.as_mut().poll(&mut cx).is_pending());
        assert!(r_granted_cancel.as_mut().poll(&mut cx).is_pending());
        assert!(r_live.as_mut().poll(&mut cx).is_pending());
        assert!(w_next.as_mut().poll(&mut cx).is_pending());
        assert!(r_after.as_mut().poll(&mut cx).is_pending());

        // Cancel a queued reader.
        drop(r_queued_cancel);

        // Dropping the initial writer grants the remaining leading readers.
        drop(g0);

        // Cancel one granted reader before poll; `r_live` still holds grant so `w_next` waits.
        drop(r_granted_cancel);
        assert!(w_next.as_mut().poll(&mut cx).is_pending());

        // `r_live` acquires and drops, promoting `w_next`.
        let Poll::Ready(gl) = r_live.as_mut().poll(&mut cx) else {
            panic!("remaining granted reader must acquire");
        };
        assert_eq!(*gl, 1);
        drop(gl);

        // Cancel `w_next` while granted; `r_after` must be promoted immediately.
        drop(w_next);
        let Poll::Ready(ga) = r_after.as_mut().poll(&mut cx) else {
            panic!("reader after cancelled granted writer must acquire");
        };
        assert_eq!(*ga, 1);
        drop(ga);

        // Lock must be completely idle and reusable.
        let mut w_final = pin!(rw.write());
        let Poll::Ready(mut gf) = w_final.as_mut().poll(&mut cx) else {
            panic!("lock must not remain wedged after cancellations");
        };
        *gf = 7;
        drop(gf);
    }
    assert_eq!(rw.into_inner(), 7);
}

#[test]
fn reentrant_waker_drop_and_wake_run_outside_spinlock() {
    let rw = Arc::new(TestRwlock::new(0));
    let mut w0 = pin!(rw.write());
    let Poll::Ready(guard) = w0.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("initial write must acquire immediately");
    };

    // 1. Displaced waker on repoll drops outside spinlock.
    let (w_disp, woke_disp, dropped_disp) = make_reentrant_waker(&rw);
    let mut fut_disp = Box::pin(rw.write());
    assert!(
        fut_disp
            .as_mut()
            .poll(&mut Context::from_waker(&w_disp))
            .is_pending()
    );
    drop(w_disp);
    assert!(
        fut_disp
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(dropped_disp.load(Ordering::Acquire));
    assert!(!woke_disp.load(Ordering::Acquire));
    drop(fut_disp);

    // 2. Cancelled future drops its waker outside spinlock.
    let (w_cancel, woke_cancel, dropped_cancel) = make_reentrant_waker(&rw);
    let mut fut_cancel = Box::pin(rw.write());
    assert!(
        fut_cancel
            .as_mut()
            .poll(&mut Context::from_waker(&w_cancel))
            .is_pending()
    );
    drop(w_cancel);
    drop(fut_cancel);
    assert!(dropped_cancel.load(Ordering::Acquire));
    assert!(!woke_cancel.load(Ordering::Acquire));

    // 3. Guard release wakes queued writer outside spinlock.
    let (w_unlock, woke_unlock, dropped_unlock) = make_reentrant_waker(&rw);
    let mut fut_wake = pin!(rw.write());
    assert!(
        fut_wake
            .as_mut()
            .poll(&mut Context::from_waker(&w_unlock))
            .is_pending()
    );
    drop(w_unlock);
    drop(guard);
    assert!(woke_unlock.load(Ordering::Acquire));
    assert!(dropped_unlock.load(Ordering::Acquire));

    let Poll::Ready(g_wake) = fut_wake
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("woken writer must acquire immediately");
    };
    drop(g_wake);

    let mut r1 = pin!(rw.read());
    assert!(
        r1.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
}
