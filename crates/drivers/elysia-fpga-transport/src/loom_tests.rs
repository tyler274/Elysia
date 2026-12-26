//! Loom DPOR concurrency proofs for [`crate::latch::AtomicTransportLatch`].

use crate::latch::{AtomicTransportLatch, TransportLatchState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_reconfigure_excludes_concurrent_lease() {
    loom::model(|| {
        let latch = Arc::new(AtomicTransportLatch::new());
        let epoch = latch.bring_online().unwrap();

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_acquire_lease());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.enter_reconfigure());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        // Lease acquisition and exclusive reconfiguration must never both succeed.
        assert!(!(r1.is_ok() && r2.is_ok()));

        match (r1, r2) {
            (Ok(e), Err(_)) => {
                assert_eq!(e, epoch);
                assert_eq!(latch.snapshot(), (TransportLatchState::Online, 1, epoch));
                latch.release_lease(e).unwrap();
            }
            (Err(_), Ok(e)) => {
                assert_eq!(e, epoch);
                assert_eq!(
                    latch.snapshot(),
                    (TransportLatchState::Reconfiguring, 0, epoch)
                );
                assert_eq!(latch.finish_reconfigure(e).unwrap(), epoch + 1);
            }
            _ => panic!("at least one transition must succeed from Online/0"),
        }
    });
}

#[test]
fn loom_fault_latch_prevents_new_lease() {
    loom::model(|| {
        let latch = Arc::new(AtomicTransportLatch::new());
        let _epoch = latch.bring_online().unwrap();

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_fault());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.try_acquire_lease());

        let _ = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        let (state, leases, _) = latch.snapshot();
        assert_eq!(state, TransportLatchState::Faulted);
        if r2.is_ok() {
            assert_eq!(leases, 1);
        } else {
            assert_eq!(leases, 0);
        }
    });
}
