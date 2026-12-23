//! Loom DPOR concurrency proofs for [`crate::hvci_gmet::npt_disjoint::WxSealLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::hvci_gmet::npt_disjoint::{NptPerm, WxSealLatch};

#[test]
fn loom_wx_seal_latch_is_monotonic_and_blocks_rwx_after_seal() {
    loom::model(|| {
        let latch = Arc::new(WxSealLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let sealer = thread::spawn(move || {
            l1.seal();
            assert!(l1.is_sealed());
            assert!(l1.allow_mapping(NptPerm::RWX).is_err());
        });

        let mapper = thread::spawn(move || {
            let first = l2.is_sealed();
            let second = l2.is_sealed();
            if first {
                assert!(second);
                assert!(l2.allow_mapping(NptPerm::RWX).is_err());
            }
            assert!(l2.allow_mapping(NptPerm::RX).is_ok());
            assert!(l2.allow_mapping(NptPerm::RW).is_ok());
        });

        sealer.join().unwrap();
        mapper.join().unwrap();
        assert!(latch.is_sealed());
        assert!(latch.allow_mapping(NptPerm::RWX).is_err());
    });
}

#[test]
fn loom_wx_seal_latch_concurrent_seals_preserve_rx_rw() {
    loom::model(|| {
        let latch = Arc::new(WxSealLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.seal());
        let t2 = thread::spawn(move || l2.seal());

        t1.join().unwrap();
        t2.join().unwrap();

        assert!(latch.is_sealed());
        assert!(latch.allow_mapping(NptPerm::RWX).is_err());
        assert!(latch.allow_mapping(NptPerm::RO).is_ok());
    });
}
