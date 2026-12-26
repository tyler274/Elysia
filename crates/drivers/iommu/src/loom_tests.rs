//! Loom DPOR concurrency tests for [`crate::vm_domain::VmDmaEpochLatch`].

use crate::vm_domain::VmDmaEpochLatch;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_vm_dma_epoch_latch_revoke_before_free() {
    loom::model(|| {
        let latch = Arc::new(VmDmaEpochLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let revoker = thread::spawn(move || {
            let e = l1.begin_revoke();
            assert!(!l1.is_reclaimable());
            let _ = l1.ack_epoch(e);
            e
        });

        let observer = thread::spawn(move || {
            let (e1, r1) = l2.snapshot();
            // Epoch 0 can never report revoked=true.
            if e1 == 0 {
                assert!(!r1);
            }
            let reclaim = l2.is_reclaimable();
            let (e2, r2) = l2.snapshot();
            assert!(e2 >= e1);
            if reclaim {
                assert!(e2 >= 1 && r2);
            }
        });

        let e = revoker.join().unwrap();
        observer.join().unwrap();
        assert_eq!(e, 1);
        assert!(latch.is_reclaimable());
    });
}

#[test]
fn loom_irq_storm_guard_single_trip_and_absorbing_mute() {
    use crate::hw_safeguards::{AtomicIrqStormGuard, IrqStormDecision};

    loom::model(|| {
        let guard = Arc::new(AtomicIrqStormGuard::new(100, 1));
        let g1 = Arc::clone(&guard);
        let g2 = Arc::clone(&guard);
        let gr = Arc::clone(&guard);

        let t1 = thread::spawn(move || g1.record_irq(10));
        let t2 = thread::spawn(move || g2.record_irq(20));
        let tr = thread::spawn(move || gr.snapshot());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let (_win, seen_count, seen_muted) = tr.join().unwrap();

        // With max_irqs_per_window = 1 and two concurrent IRQs, exactly one
        // thread is allowed and exactly one trips the mute latch.
        let allows =
            usize::from(r1 == IrqStormDecision::Allow) + usize::from(r2 == IrqStormDecision::Allow);
        let trips = usize::from(r1 == IrqStormDecision::TripMute)
            + usize::from(r2 == IrqStormDecision::TripMute);
        assert_eq!(allows, 1);
        assert_eq!(trips, 1);
        assert!(guard.is_muted());
        if seen_muted {
            assert!(seen_count >= 2);
        }
    });
}
