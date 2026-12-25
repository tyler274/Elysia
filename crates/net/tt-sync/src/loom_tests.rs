// SPDX-License-Identifier: MIT
//! Loom DPOR concurrency proofs for `tt-sync` (`SharedClockSnapshot` and
//! `AtomicGuardianLatch`).

use crate::sync_bus::{AtomicGuardianLatch, ClockSnapshot, SharedClockSnapshot};
use crate::tas::FaultState;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_seqlock_snapshot_never_tears() {
    loom::model(|| {
        let bus = Arc::new(SharedClockSnapshot::new());
        let s1 = ClockSnapshot {
            global_time_ns: 1_000,
            epoch: 1,
            max_error_ns: 10,
        };
        let s2 = ClockSnapshot {
            global_time_ns: 2_000,
            epoch: 2,
            max_error_ns: 20,
        };
        bus.publish(s1);

        let w = Arc::clone(&bus);
        let r = Arc::clone(&bus);

        let writer = thread::spawn(move || {
            w.publish(s2);
        });
        let reader = thread::spawn(move || r.read_snapshot(4));

        writer.join().unwrap();
        if let Some(observed) = reader.join().unwrap() {
            assert!(
                observed == s1 || observed == s2,
                "observed torn clock snapshot: {observed:?}"
            );
        }
    });
}

#[test]
fn loom_guardian_latch_monotonic_isolation() {
    loom::model(|| {
        let latch = Arc::new(AtomicGuardianLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.escalate(FaultState::Warn));
        let t2 = thread::spawn(move || l2.escalate(FaultState::Isolated));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!(r1 >= FaultState::Warn);
        assert_eq!(r2, FaultState::Isolated);
        assert_eq!(latch.load(), FaultState::Isolated);
        // Any later downgrade attempt cannot leave Isolated.
        assert_eq!(latch.escalate(FaultState::Healthy), FaultState::Isolated);
        assert_eq!(latch.escalate(FaultState::Warn), FaultState::Isolated);
    });
}
