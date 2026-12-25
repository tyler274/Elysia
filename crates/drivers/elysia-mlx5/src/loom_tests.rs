//! Loom DPOR concurrency tests for `elysia-mlx5`.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;

use crate::doorbell::AtomicDoorbellPi;
use crate::gpudirect::AtomicRevokeLatch;

#[test]
fn loom_doorbell_pi_monotonic_advance() {
    loom::model(|| {
        let db = Arc::new(AtomicDoorbellPi::new());
        let d1 = Arc::clone(&db);
        let d2 = Arc::clone(&db);

        let t1 = thread::spawn(move || d1.publish(5));
        let t2 = thread::spawn(move || d2.publish(12));

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();
        assert_eq!(db.load(), 12);
    });
}

#[test]
fn loom_gpudirect_revoke_fence_prevents_premature_free() {
    loom::model(|| {
        let latch = Arc::new(AtomicRevokeLatch::new());
        let iommu_unmapped = Arc::new(AtomicBool::new(false));

        let l1 = Arc::clone(&latch);
        let u1 = Arc::clone(&iommu_unmapped);
        let l2 = Arc::clone(&latch);
        let u2 = Arc::clone(&iommu_unmapped);

        let flusher = thread::spawn(move || {
            u1.store(true, Ordering::Release);
            l1.signal_flushed();
        });

        let reclaimer = thread::spawn(move || {
            if l2.can_free() {
                assert!(u2.load(Ordering::Acquire));
            }
        });

        flusher.join().unwrap();
        reclaimer.join().unwrap();
        assert!(latch.can_free());
    });
}
