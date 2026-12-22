//! Loom DPOR concurrency proofs for [`AtomicMapRef`].

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;

use crate::p2p_fsm::AtomicMapRef;

/// Proves that concurrent `try_get_live` vs `begin_invalidate` + `put` signals
/// unmap/drain **exactly once** and never leaks or double-frees.
#[test]
fn loom_atomic_map_ref_drains_exactly_once() {
    loom::model(|| {
        let r = Arc::new(AtomicMapRef::new());
        let drain_signals = Arc::new(AtomicUsize::new(0));
        let invalidation_done = Arc::new(AtomicBool::new(false));

        let r1 = Arc::clone(&r);
        let d1 = Arc::clone(&drain_signals);
        let t_reader = thread::spawn(move || {
            if r1.try_get_live() && r1.put() {
                d1.fetch_add(1, Ordering::AcqRel);
            }
        });

        let r2 = Arc::clone(&r);
        let d2 = Arc::clone(&drain_signals);
        let f2 = Arc::clone(&invalidation_done);
        let t_inv = thread::spawn(move || {
            if r2.begin_invalidate() {
                d2.fetch_add(1, Ordering::AcqRel);
            }
            f2.store(true, Ordering::Release);
        });

        t_reader.join().unwrap();
        t_inv.join().unwrap();

        assert!(invalidation_done.load(Ordering::Acquire));
        assert_eq!(drain_signals.load(Ordering::Acquire), 1);
        // After drain, no caller may resurrect the mapping.
        assert!(!r.try_get_live());
    });
}

/// Proves two concurrent `try_get_live` acquirers racing with
/// `begin_invalidate` never resurrect a dead mapping and signal drain exactly
/// once.
#[test]
fn loom_atomic_map_ref_two_readers_and_invalidate() {
    loom::model(|| {
        let r = Arc::new(AtomicMapRef::new());
        let drain_signals = Arc::new(AtomicUsize::new(0));

        let r1 = Arc::clone(&r);
        let d1 = Arc::clone(&drain_signals);
        let t1 = thread::spawn(move || {
            if r1.try_get_live() && r1.put() {
                d1.fetch_add(1, Ordering::AcqRel);
            }
        });

        let r2 = Arc::clone(&r);
        let d2 = Arc::clone(&drain_signals);
        let t2 = thread::spawn(move || {
            if r2.try_get_live() && r2.put() {
                d2.fetch_add(1, Ordering::AcqRel);
            }
        });

        let drained_now = r.begin_invalidate();
        if drained_now {
            drain_signals.fetch_add(1, Ordering::AcqRel);
        }

        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(drain_signals.load(Ordering::Acquire), 1);
        assert!(!r.try_get_live());
    });
}

/// Proves concurrent `try_pin_for_txg` + `unpin_and_check_drain` racing with
/// `begin_commit_and_check_drain` + `mark_txg_committed` drains exactly once
/// and advances the committed TXG watermark monotonically.
#[test]
fn loom_zfs_p2p_fence_drains_once_and_monotonic_txg() {
    loom::model(|| {
        let fence = Arc::new(crate::zfs_bridge::ZfsP2pFence::new(10));
        let drains = Arc::new(AtomicUsize::new(0));

        let f1 = Arc::clone(&fence);
        let d1 = Arc::clone(&drains);
        let t_pinner = thread::spawn(move || {
            if f1.try_pin_for_txg(11) && f1.unpin_and_check_drain() {
                d1.fetch_add(1, Ordering::AcqRel);
            }
        });

        let f2 = Arc::clone(&fence);
        let d2 = Arc::clone(&drains);
        let t_commit = thread::spawn(move || {
            if f2.begin_commit_and_check_drain() {
                d2.fetch_add(1, Ordering::AcqRel);
            }
            f2.mark_txg_committed(11);
            f2.mark_txg_committed(9);
        });

        t_pinner.join().unwrap();
        t_commit.join().unwrap();

        assert_eq!(drains.load(Ordering::Acquire), 1);
        assert_eq!(fence.committed_txg(), 11);
        assert!(!fence.try_pin_for_txg(12));
    });
}
