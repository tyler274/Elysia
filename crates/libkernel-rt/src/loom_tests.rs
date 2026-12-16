//! Loom DPOR concurrency tests for `libkernel-rt` (`AtomicPartitionBudget`).

use crate::RtError;
use crate::fault_policy::AtomicPartitionBudget;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_concurrent_consume_and_quarantine_latch() {
    loom::model(|| {
        let budget = Arc::new(AtomicPartitionBudget::new(100));
        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);

        let t1 = thread::spawn(move || b1.try_consume(40));
        let t2 = thread::spawn(move || {
            b2.quarantine();
            b2.try_consume(10)
        });

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(r2, Err(RtError::Quarantined));
        let (rem, quarantined) = budget.snapshot();
        assert!(quarantined);
        assert_eq!(rem, 0);
        if let Ok(left) = r1 {
            assert_eq!(left, 60);
        }
    });
}

#[test]
fn loom_concurrent_consume_and_replenish_preserves_non_negative_budget() {
    loom::model(|| {
        let budget = Arc::new(AtomicPartitionBudget::new(50));
        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);

        let t1 = thread::spawn(move || b1.try_consume(30));
        let t2 = thread::spawn(move || b2.replenish(80));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!(r1.is_ok());
        assert!(r2.is_ok());
        let (rem, quarantined) = budget.snapshot();
        assert!(!quarantined);
        assert!(rem == 50 || rem == 80);
    });
}
