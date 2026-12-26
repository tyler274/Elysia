//! Loom DPOR concurrency proofs for [`DatasetPool`] spawn/reap lifecycles.

use loom::sync::Arc;
use loom::thread;

use super::dataset::{DatasetPool, DatasetState};

#[test]
fn loom_concurrent_spawn_no_double_alloc() {
    loom::model(|| {
        let pool = Arc::new(DatasetPool::<1>::new());
        let p1 = Arc::clone(&pool);
        let p2 = Arc::clone(&pool);

        let t1 = thread::spawn(move || p1.acquire(0));
        let t2 = thread::spawn(move || p2.acquire(0));

        let w1 = t1.join().expect("thread 1");
        let w2 = t2.join().expect("thread 2");
        assert_ne!(w1, w2, "strictly one worker may allocate slot 0");
        assert!(pool.mark_mounted(0));
        assert!(pool.begin_reap(0));
        assert!(pool.finish_reap(0));
        assert!(pool.recycle(0));

        let s = pool.summary();
        assert_eq!(s.free, 1);
        assert_eq!(s.active(), 0);
        assert_eq!(s.total_reaped, 1);
    });
}

#[test]
fn loom_concurrent_reap_single_winner() {
    loom::model(|| {
        let pool = Arc::new(DatasetPool::<1>::new());
        assert!(pool.acquire(0));
        assert!(pool.mark_mounted(0));

        let p1 = Arc::clone(&pool);
        let p2 = Arc::clone(&pool);
        let t1 = thread::spawn(move || {
            if p1.begin_reap(0) {
                assert!(p1.finish_reap(0));
                assert!(p1.recycle(0));
                true
            } else {
                false
            }
        });
        let t2 = thread::spawn(move || {
            if p2.begin_reap(0) {
                assert!(p2.finish_reap(0));
                assert!(p2.recycle(0));
                true
            } else {
                false
            }
        });

        let r1 = t1.join().expect("thread 1");
        let r2 = t2.join().expect("thread 2");
        assert_ne!(r1, r2, "strictly one reaper may destroy slot 0");
        assert_eq!(pool.state(0), Some(DatasetState::Free));
        assert_eq!(pool.summary().total_reaped, 1);
    });
}

#[test]
fn loom_disjoint_spawn_reap_zero_leaks() {
    loom::model(|| {
        let pool = Arc::new(DatasetPool::<2>::new());
        let p1 = Arc::clone(&pool);
        let p2 = Arc::clone(&pool);

        let t1 = thread::spawn(move || {
            if let Some(g) = p1.acquire_guarded(0) {
                assert!(g.mark_mounted());
            }
        });
        let t2 = thread::spawn(move || {
            if let Some(g) = p2.acquire_guarded(1) {
                assert!(g.mark_mounted());
            }
        });

        t1.join().expect("thread 1");
        t2.join().expect("thread 2");

        let s = pool.summary();
        assert_eq!(s.free, 2);
        assert_eq!(s.active(), 0);
        assert_eq!(s.total_reaped, 2);
    });
}

#[test]
fn loom_begin_reap_vs_mark_mounted_never_skips_reap() {
    loom::model(|| {
        let pool = Arc::new(DatasetPool::<1>::new());
        assert!(pool.acquire(0));

        let p1 = Arc::clone(&pool);
        let p2 = Arc::clone(&pool);
        let t1 = thread::spawn(move || p1.mark_mounted(0));
        let t2 = thread::spawn(move || p2.begin_reap(0));

        let _mounted = t1.join().expect("mount thread");
        let reaped = t2.join().expect("reap thread");
        // Slot started in Allocating and only mark_mounted raced, so begin_reap must ALWAYS win.
        assert!(
            reaped,
            "begin_reap missed concurrent ALLOCATING->MOUNTED transition"
        );
        assert_eq!(pool.state(0), Some(DatasetState::Reaping));
    });
}
