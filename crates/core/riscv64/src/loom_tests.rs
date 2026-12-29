//! Loom DPOR concurrency test for [`crate::sud::SudAtomicFlag`].

use crate::sud::SudAtomicFlag;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_sud_atomic_flag_monotonic_generation() {
    loom::model(|| {
        let flag = Arc::new(SudAtomicFlag::new(false));
        let w1 = Arc::clone(&flag);
        let w2 = Arc::clone(&flag);
        let r = Arc::clone(&flag);

        let t1 = thread::spawn(move || {
            w1.set_active(true);
        });
        let t2 = thread::spawn(move || {
            w2.set_active(false);
        });
        let t3 = thread::spawn(move || {
            let (g1, _) = r.load();
            let (g2, _) = r.load();
            assert!(g2 >= g1);
            assert!(g2 <= 2);
        });

        t1.join().unwrap();
        t2.join().unwrap();
        t3.join().unwrap();

        assert_eq!(flag.load().0, 2);
    });
}

#[test]
fn loom_hsm_latch_single_winner() {
    use crate::sbi::AtomicHsmLatch;

    loom::model(|| {
        let latch = Arc::new(AtomicHsmLatch::new());
        let c1 = Arc::clone(&latch);
        let c2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || c1.try_claim_start());
        let t2 = thread::spawn(move || c2.try_claim_start());

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();
        assert_ne!(w1, w2);
        assert!(latch.is_claimed());
    });
}
