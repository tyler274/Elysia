//! Loom DPOR concurrency proofs for [`AtomicGdsPinFence`].

use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::gds_llm::AtomicGdsPinFence;

#[test]
fn loom_gds_pin_vs_scrub_reclaim_drains_once() {
    loom::model(|| {
        let fence = Arc::new(AtomicGdsPinFence::new());
        let drains = Arc::new(AtomicUsize::new(0));

        let f1 = Arc::clone(&fence);
        let d1 = Arc::clone(&drains);
        let t_pinner = thread::spawn(move || {
            if f1.try_pin() && f1.unpin_and_check_drain() {
                d1.fetch_add(1, Ordering::AcqRel);
            }
        });

        let f2 = Arc::clone(&fence);
        let d2 = Arc::clone(&drains);
        let t_reclaim = thread::spawn(move || {
            if f2.begin_scrub_reclaim_and_check_drain() {
                d2.fetch_add(1, Ordering::AcqRel);
            }
        });

        t_pinner.join().unwrap();
        t_reclaim.join().unwrap();

        assert_eq!(drains.load(Ordering::Acquire), 1);
        assert!(fence.is_drained());
        assert_eq!(fence.active_pins(), 0);
        assert!(!fence.try_pin());
    });
}

#[test]
fn loom_gds_pin_vs_dma_cancel_and_scrub_drains_once() {
    loom::model(|| {
        let fence = Arc::new(AtomicGdsPinFence::new());
        let drains = Arc::new(AtomicUsize::new(0));

        let f1 = Arc::clone(&fence);
        let d1 = Arc::clone(&drains);
        let t_pinner = thread::spawn(move || {
            if f1.try_pin() && f1.unpin_and_check_drain() {
                d1.fetch_add(1, Ordering::AcqRel);
            }
        });

        let f2 = Arc::clone(&fence);
        let d2 = Arc::clone(&drains);
        let t_cancel = thread::spawn(move || {
            if f2.cancel_dma_and_check_drain() {
                d2.fetch_add(1, Ordering::AcqRel);
            }
        });

        if fence.begin_scrub_reclaim_and_check_drain() {
            drains.fetch_add(1, Ordering::AcqRel);
        }

        t_pinner.join().unwrap();
        t_cancel.join().unwrap();

        assert_eq!(drains.load(Ordering::Acquire), 1);
        assert!(fence.is_drained());
        assert_eq!(fence.active_pins(), 0);
        assert!(!fence.try_pin());
    });
}
