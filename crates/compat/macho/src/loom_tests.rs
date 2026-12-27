//! Loom DPOR concurrency verification for [`crate::latch::AtomicDarwinLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicDarwinLatch;

#[test]
fn loom_darwin_latch_fault_absorbs_slice_load() {
    loom::model(|| {
        let latch = Arc::new(AtomicDarwinLatch::new(1, 0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.record_slice_loaded();
        });
        let t2 = thread::spawn(move || {
            let (_, _, faulted) = l2.latch_fault();
            assert!(faulted);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, loaded, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(loaded, 1);
        assert!(faulted);
    });
}

#[test]
fn loom_darwin_latch_epoch_preserves_fault() {
    loom::model(|| {
        let latch = Arc::new(AtomicDarwinLatch::new(0, 2));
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

        let (epoch, loaded, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(loaded, 2);
        assert!(faulted);
    });
}
