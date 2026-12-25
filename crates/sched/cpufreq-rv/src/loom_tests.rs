//! Loom DPOR concurrency tests for [`crate::sstc_fie::SstcFieAtomic`].

use crate::dt_capacity::SCHED_CAPACITY_SCALE;
use crate::sstc_fie::SstcFieAtomic;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_sstc_fie_atomic_no_tear_and_bounded() {
    loom::model(|| {
        let snap = Arc::new(SstcFieAtomic::new(512));
        let w1 = Arc::clone(&snap);
        let w2 = Arc::clone(&snap);
        let r = Arc::clone(&snap);

        let t1 = thread::spawn(move || {
            w1.publish_scale(768);
        });
        let t2 = thread::spawn(move || {
            // Out-of-range value must be clamped before becoming visible.
            w2.publish_scale(SCHED_CAPACITY_SCALE + 500);
        });
        let t3 = thread::spawn(move || {
            let (g1, s1) = r.load_snapshot();
            assert!(s1 <= SCHED_CAPACITY_SCALE);
            let (g2, s2) = r.load_snapshot();
            assert!(s2 <= SCHED_CAPACITY_SCALE);
            assert!(g2 >= g1);
        });

        t1.join().unwrap();
        t2.join().unwrap();
        t3.join().unwrap();

        let (g_end, s_end) = snap.load_snapshot();
        assert_eq!(g_end, 2);
        assert!(s_end <= SCHED_CAPACITY_SCALE);
    });
}
