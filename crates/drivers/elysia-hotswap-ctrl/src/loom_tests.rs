//! Loom DPOR concurrency proofs for [`AtomicHotswapFence`] (`DAB-1431`).

use loom::sync::Arc;
use loom::thread;

use crate::AtomicHotswapFence;

#[test]
fn loom_hotswap_fence_fault_is_absorbing() {
    loom::model(|| {
        let fence = Arc::new(AtomicHotswapFence::new());

        let f1 = Arc::clone(&fence);
        let t1 = thread::spawn(move || f1.advance_epoch());

        let f2 = Arc::clone(&fence);
        let t2 = thread::spawn(move || {
            f2.trip_fault();
        });

        let r1 = t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, faulted) = fence.load();
        assert!(faulted);
        assert!(epoch <= 1);
        if r1.is_ok() {
            assert_eq!(epoch, 1);
        }
        assert!(fence.advance_epoch().is_err());
    });
}
