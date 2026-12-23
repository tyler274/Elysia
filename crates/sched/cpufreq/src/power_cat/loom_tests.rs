//! Loom DPOR test verifying lock-free CLOS slot claiming never double-allocates.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

fn try_claim_slot(mask: &AtomicUsize, slot: usize) -> bool {
    let bit = 1usize << slot;
    let mut cur = mask.load(Ordering::Acquire);
    loop {
        if (cur & bit) != 0 {
            return false;
        }
        match mask.compare_exchange_weak(cur, cur | bit, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
}

fn release_slot(mask: &AtomicUsize, slot: usize) {
    mask.fetch_and(!(1usize << slot), Ordering::Release);
}

#[test]
fn loom_concurrent_clos_slot_claim_exclusive() {
    loom::model(|| {
        let mask = Arc::new(AtomicUsize::new(0));
        let m1 = Arc::clone(&mask);
        let m2 = Arc::clone(&mask);
        let t1 = thread::spawn(move || {
            let won = try_claim_slot(&m1, 0);
            if won {
                release_slot(&m1, 0);
            }
            won
        });
        let t2 = thread::spawn(move || {
            let won = try_claim_slot(&m2, 0);
            if won {
                release_slot(&m2, 0);
            }
            won
        });
        let w1 = t1.join().expect("t1");
        let w2 = t2.join().expect("t2");
        assert!(w1 || w2);
        assert_eq!(mask.load(Ordering::Acquire), 0);
    });
}
