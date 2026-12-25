//! Loom DPOR concurrency tests for `elysia-nv-uabi`.

use loom::sync::Arc;
use loom::thread;

use crate::capabilities::{AtomicCapPhase, NegotiationPhase};

#[test]
fn loom_atomic_cap_phase_monotonic_no_regression() {
    loom::model(|| {
        let latch = Arc::new(AtomicCapPhase::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let ok_probe = l1.advance(NegotiationPhase::Initial, NegotiationPhase::Probed);
            let ok_neg = l1.advance(NegotiationPhase::Probed, NegotiationPhase::Negotiated);
            (ok_probe, ok_neg)
        });

        let t2 = thread::spawn(move || {
            let ok_probe = l2.advance(NegotiationPhase::Initial, NegotiationPhase::Probed);
            // Attempt illegal regression; must always fail.
            let ok_regress = l2.advance(NegotiationPhase::Probed, NegotiationPhase::Initial);
            assert!(!ok_regress);
            ok_probe
        });

        let (p1, _) = t1.join().unwrap();
        let p2 = t2.join().unwrap();
        assert_eq!(u8::from(p1) + u8::from(p2), 1);
        assert!((latch.load() as u8) >= (NegotiationPhase::Probed as u8));
    });
}

#[test]
fn loom_atomic_cap_lock_wins_against_concurrent_probe() {
    loom::model(|| {
        let latch = Arc::new(AtomicCapPhase::new());
        assert!(latch.advance(NegotiationPhase::Initial, NegotiationPhase::Probed));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            if l1.advance(NegotiationPhase::Probed, NegotiationPhase::Negotiated) {
                l1.advance(NegotiationPhase::Negotiated, NegotiationPhase::Locked)
            } else {
                false
            }
        });

        let t2 =
            thread::spawn(move || l2.advance(NegotiationPhase::Probed, NegotiationPhase::Locked));

        let locked1 = t1.join().unwrap();
        let locked2 = t2.join().unwrap();
        assert_eq!(u8::from(locked1) + u8::from(locked2), 1);
        assert_eq!(latch.load(), NegotiationPhase::Locked);
    });
}
