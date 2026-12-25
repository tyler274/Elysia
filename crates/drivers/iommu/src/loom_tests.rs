//! Loom DPOR concurrency tests for [`crate::vm_domain::VmDmaEpochLatch`].

use crate::vm_domain::VmDmaEpochLatch;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_vm_dma_epoch_latch_revoke_before_free() {
    loom::model(|| {
        let latch = Arc::new(VmDmaEpochLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let revoker = thread::spawn(move || {
            let e = l1.begin_revoke();
            assert!(!l1.is_reclaimable());
            let _ = l1.ack_epoch(e);
            e
        });

        let observer = thread::spawn(move || {
            let (e1, r1) = l2.snapshot();
            // Epoch 0 can never report revoked=true.
            if e1 == 0 {
                assert!(!r1);
            }
            let reclaim = l2.is_reclaimable();
            let (e2, r2) = l2.snapshot();
            assert!(e2 >= e1);
            if reclaim {
                assert!(e2 >= 1 && r2);
            }
        });

        let e = revoker.join().unwrap();
        observer.join().unwrap();
        assert_eq!(e, 1);
        assert!(latch.is_reclaimable());
    });
}
