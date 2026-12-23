//! Loom DPOR concurrency models for [`CrossCcdSlot`].

use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::assurance_oracle::migration::CrossCcdSlot;

/// Proves two CCDs racing to migrate the same task achieve **exactly one**
/// successful migration with strictly monotonic epoch advancement.
#[test]
fn loom_cross_ccd_migration_single_owner() {
    loom::model(|| {
        let slot = Arc::new(CrossCcdSlot::new());
        assert!(slot.try_place(42, 0, false));
        let wins = Arc::new(AtomicUsize::new(0));

        let s1 = Arc::clone(&slot);
        let w1 = Arc::clone(&wins);
        let t_ccd1 = thread::spawn(move || {
            if s1.try_migrate(0, 1, 1) == Some(2) {
                w1.fetch_add(1, Ordering::AcqRel);
            }
        });

        let s2 = Arc::clone(&slot);
        let w2 = Arc::clone(&wins);
        let t_ccd2 = thread::spawn(move || {
            if s2.try_migrate(0, 1, 2) == Some(2) {
                w2.fetch_add(1, Ordering::AcqRel);
            }
        });

        t_ccd1.join().unwrap();
        t_ccd2.join().unwrap();

        assert_eq!(wins.load(Ordering::Acquire), 1);
        let (task, cluster, epoch, locked) = slot.snapshot();
        assert_eq!(task, 42);
        assert!(cluster == 1 || cluster == 2);
        assert_eq!(epoch, 2);
        assert!(!locked);
    });
}

/// Proves concurrent migration racing with `lock_rt` preserves Hard-RT
/// isolation: if `lock_rt` wins before migration, cluster stays pinned at `0`.
#[test]
fn loom_rt_locked_slot_blocks_migration() {
    loom::model(|| {
        let slot = Arc::new(CrossCcdSlot::new());
        assert!(slot.try_place(99, 0, false));

        let s1 = Arc::clone(&slot);
        let t_mig = thread::spawn(move || s1.try_migrate(0, 1, 1));

        let s2 = Arc::clone(&slot);
        let t_lock = thread::spawn(move || s2.lock_rt());

        let mig = t_mig.join().unwrap();
        let locked = t_lock.join().unwrap();
        assert!(locked);

        let (task, cluster, epoch, is_locked) = slot.snapshot();
        assert_eq!(task, 99);
        assert!(is_locked);
        if mig.is_some() {
            assert_eq!(cluster, 1);
            assert_eq!(epoch, 2);
        } else {
            assert_eq!(cluster, 0);
            assert_eq!(epoch, 1);
        }
        // Once locked, no subsequent migration may succeed.
        assert_eq!(slot.try_migrate(cluster, epoch, 2), None);
    });
}
