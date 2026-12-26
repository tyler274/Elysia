//! Loom DPOR concurrency models for `AtomicRingFence`.

use loom::sync::Arc;
use loom::thread;

use crate::axi_dma::{AtomicRingFence, RingPhase};

#[test]
fn loom_ring_fence_revoke_blocks_new_submit() {
    loom::model(|| {
        let fence = Arc::new(AtomicRingFence::new(7));
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let revoker = thread::spawn(move || {
            f1.revoke();
        });
        let submitter = thread::spawn(move || f2.try_acquire(7));

        revoker.join().unwrap();
        let res = submitter.join().unwrap();
        let (phase, epoch, in_flight) = fence.snapshot();
        assert_eq!(phase, RingPhase::Revoked);
        assert_eq!(epoch, 7);
        if res.is_ok() {
            assert_eq!(in_flight, 1);
            assert!(!fence.can_reclaim_buffers());
        } else {
            assert_eq!(in_flight, 0);
            assert!(fence.can_reclaim_buffers());
        }
    });
}

#[test]
fn loom_ring_fence_drain_before_reclaim() {
    loom::model(|| {
        let fence = Arc::new(AtomicRingFence::new(3));
        assert!(fence.try_acquire(3).is_ok());
        assert!(!fence.can_reclaim_buffers());

        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let revoker = thread::spawn(move || {
            f1.revoke();
        });
        let completer = thread::spawn(move || f2.release(3));

        revoker.join().unwrap();
        assert_eq!(completer.join().unwrap(), Ok(0));
        assert!(fence.can_reclaim_buffers());
    });
}
