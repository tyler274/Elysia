//! Loom DPOR concurrency tests for `AtomicSafetyLatch` and `AtomicReintGate`.

use crate::lockstep::AtomicSafetyLatch;
use crate::reintegration::{AtomicReintGate, ReplicaLifecycle};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_safety_latch_trip_is_monotonic_and_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicSafetyLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.trip());
        let t2 = thread::spawn(move || l2.trip());
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_ne!(r1, r2, "exactly one thread wins the Armed->Tripped edge");
        assert!(!latch.is_armed());
    });
}

#[test]
fn loom_reint_gate_single_scrub_owner() {
    loom::model(|| {
        let gate = Arc::new(AtomicReintGate::new_isolated());
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);
        let t1 = thread::spawn(move || g1.try_begin_scrub());
        let t2 = thread::spawn(move || g2.try_begin_scrub());
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_ne!(r1, r2, "exactly one thread claims Isolated->Scrubbing");
        assert_eq!(gate.raw_phase(), ReplicaLifecycle::Scrubbing as u8);
    });
}
