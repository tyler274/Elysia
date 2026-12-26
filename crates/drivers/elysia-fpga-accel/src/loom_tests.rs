//! Loom DPOR concurrency models for `AtomicAccelGate`.

use loom::{sync::Arc, thread};

use crate::common::{AccelHealth, AtomicAccelGate};

#[test]
fn loom_poison_latch_is_absorbing_under_race() {
    loom::model(|| {
        let gate = Arc::new(AtomicAccelGate::new(AccelHealth::Healthy));
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);

        let t1 = thread::spawn(move || g1.latch_health(AccelHealth::Poisoned));
        let t2 = thread::spawn(move || {
            let _ = g2.latch_health(AccelHealth::Degraded);
            g2.latch_health(AccelHealth::Healthy)
        });

        let _ = t1.join().unwrap();
        let after = t2.join().unwrap();
        // Once poisoned, no concurrent thread may ever restore Healthy/Degraded.
        assert!(gate.is_latched_offline());
        let _ = after;
    });
}

#[test]
fn loom_epoch_monotonic_on_degradation() {
    loom::model(|| {
        let gate = Arc::new(AtomicAccelGate::new(AccelHealth::Healthy));
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);

        let t1 = thread::spawn(move || g1.latch_health(AccelHealth::Degraded));
        let t2 = thread::spawn(move || g2.latch_health(AccelHealth::Absent));

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();
        assert_eq!(gate.health(), AccelHealth::Absent);
        assert!(gate.epoch() >= 1);
    });
}
