//! Loom DPOR concurrency proofs for [`ReclaimTable`].

use loom::sync::Arc;
use loom::thread;

use crate::oracle::reclaim_slot::{
    PIN_SECRET_RT, ReclaimTable, STATE_FREED, STATE_RESIDENT, STATE_WRITEBACK,
};

#[test]
fn loom_writeback_vs_rt_opt_out_mutual_exclusion() {
    loom::model(|| {
        let table = Arc::new(ReclaimTable::<1>::new());
        let t_a = Arc::clone(&table);
        let t_b = Arc::clone(&table);

        let pin = thread::spawn(move || t_a.opt_out_rt_or_secret(0));
        let wb = thread::spawn(move || t_b.try_start_writeback(0));

        let pinned = pin.join().expect("pin thread");
        let started_wb = wb.join().expect("writeback thread");

        assert_ne!(
            pinned, started_wb,
            "RT/secret opt-out and writeback start must be mutually exclusive"
        );
        if pinned {
            assert_eq!(table.raw(0), Some(STATE_RESIDENT | PIN_SECRET_RT));
            assert!(!table.try_start_writeback(0));
            assert!(!table.finish_writeback(0));
            assert!(!table.try_free(0));
        } else {
            assert_eq!(table.raw(0), Some(STATE_WRITEBACK));
            assert!(!table.opt_out_rt_or_secret(0));
            assert!(table.finish_writeback(0));
            assert!(table.try_free(0));
            assert_eq!(table.raw(0), Some(STATE_FREED));
        }
    });
}

#[test]
fn loom_concurrent_writeback_single_winner_no_double_free() {
    loom::model(|| {
        let table = Arc::new(ReclaimTable::<1>::new());
        let t_a = Arc::clone(&table);
        let t_b = Arc::clone(&table);

        let h1 = thread::spawn(move || {
            if t_a.try_start_writeback(0) {
                assert!(t_a.finish_writeback(0));
                assert!(t_a.try_free(0));
                true
            } else {
                false
            }
        });
        let h2 = thread::spawn(move || {
            if t_b.try_start_writeback(0) {
                assert!(t_b.finish_writeback(0));
                assert!(t_b.try_free(0));
                true
            } else {
                false
            }
        });

        let w1 = h1.join().expect("thread 1");
        let w2 = h2.join().expect("thread 2");
        assert_ne!(w1, w2, "strictly one writeback/free cycle may succeed");
        assert_eq!(table.raw(0), Some(STATE_FREED));
        assert!(!table.try_free(0));
    });
}
