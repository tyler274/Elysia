//! Loom DPOR concurrency verification for [`crate::latch::AtomicVgspLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicVgspLatch;

#[test]
fn loom_vgsp_latch_fault_absorbs_register() {
    loom::model(|| {
        let latch = Arc::new(AtomicVgspLatch::new(1, 0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.register_tenant();
        });
        let t2 = thread::spawn(move || {
            let (_, _, faulted) = l2.latch_fault();
            assert!(faulted);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, active, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(active, 1);
        assert!(faulted);
    });
}

#[test]
fn loom_vgsp_latch_epoch_preserves_fault() {
    loom::model(|| {
        let latch = Arc::new(AtomicVgspLatch::new(0, 2));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.advance_epoch();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.latch_fault();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, active, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(active, 2);
        assert!(faulted);
    });
}

#[test]
fn loom_vgsp_latch_fault_absorbs_unregister() {
    loom::model(|| {
        let latch = Arc::new(AtomicVgspLatch::new(2, 1));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.unregister_tenant();
        });
        let t2 = thread::spawn(move || {
            let (_, _, faulted) = l2.latch_fault();
            assert!(faulted);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, active, faulted) = latch.snapshot();
        assert_eq!(epoch, 2);
        assert_eq!(active, 0);
        assert!(faulted);
    });
}
