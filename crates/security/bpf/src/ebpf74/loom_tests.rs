//! Loom DPOR concurrency proofs for [`LoaderSlotTable`].

use loom::sync::Arc;
use loom::thread;

use crate::ebpf74::loader::{LoaderSlotTable, SLOT_LOADED, SLOT_REJECTED, SLOT_VERIFIED};

#[test]
fn loom_concurrent_verify_claim_single_winner() {
    loom::model(|| {
        let table = Arc::new(LoaderSlotTable::<1>::new());
        let t1_tbl = Arc::clone(&table);
        let t2_tbl = Arc::clone(&table);

        let h1 = thread::spawn(move || t1_tbl.try_begin_verify(0));
        let h2 = thread::spawn(move || t2_tbl.try_begin_verify(0));

        let w1 = h1.join().expect("thread 1");
        let w2 = h2.join().expect("thread 2");
        assert_ne!(w1, w2, "strictly one worker may claim verification");
        assert!(table.mark_verified(0));
        assert_eq!(table.raw(0), Some(SLOT_VERIFIED));
        assert!(table.try_commit_load(0));
        assert!(!table.try_reject(0), "loaded slot must be absorbing");
        assert_eq!(table.raw(0), Some(SLOT_LOADED));
    });
}

#[test]
fn loom_commit_vs_reject_mutual_exclusion() {
    loom::model(|| {
        let table = Arc::new(LoaderSlotTable::<1>::new());
        assert!(table.try_begin_verify(0));
        assert!(table.mark_verified(0));

        let t1_tbl = Arc::clone(&table);
        let t2_tbl = Arc::clone(&table);
        let h1 = thread::spawn(move || t1_tbl.try_commit_load(0));
        let h2 = thread::spawn(move || t2_tbl.try_reject(0));

        let loaded = h1.join().expect("load thread");
        let rejected = h2.join().expect("reject thread");
        assert_ne!(
            loaded, rejected,
            "commit_load and reject must be mutually exclusive"
        );
        if loaded {
            assert_eq!(table.raw(0), Some(SLOT_LOADED));
            assert!(!table.try_reject(0));
        } else {
            assert_eq!(table.raw(0), Some(SLOT_REJECTED));
            assert!(!table.try_commit_load(0));
        }
    });
}

#[test]
fn loom_reject_vs_mark_verified_never_drops_rejection() {
    loom::model(|| {
        let table = Arc::new(LoaderSlotTable::<1>::new());
        assert!(table.try_begin_verify(0));

        let t1_tbl = Arc::clone(&table);
        let t2_tbl = Arc::clone(&table);
        let h1 = thread::spawn(move || t1_tbl.mark_verified(0));
        let h2 = thread::spawn(move || t2_tbl.try_reject(0));

        let _marked = h1.join().expect("verify thread");
        let rejected = h2.join().expect("reject thread");
        // No commit_load ran, so try_reject from VERIFYING/VERIFIED must ALWAYS succeed.
        assert!(rejected, "try_reject missed concurrent VERIFYING->VERIFIED");
        assert_eq!(table.raw(0), Some(SLOT_REJECTED));
        assert!(!table.try_commit_load(0));
    });
}
