//! Loom DPOR concurrency proofs for `AtomicFpgaSlotState`.

use crate::manager::{AtomicFpgaSlotState, SLOT_DECOUPLED_BIT, SLOT_ERROR_BIT};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

#[test]
fn loom_exclusive_pr_acquire_mutual_exclusion() {
    loom::model(|| {
        let slot = Arc::new(AtomicFpgaSlotState::new(1));
        let winners = Arc::new(AtomicUsize::new(0));

        let s1 = Arc::clone(&slot);
        let w1 = Arc::clone(&winners);
        let t1 = thread::spawn(move || {
            if s1.try_acquire_pr().is_ok() {
                w1.fetch_add(1, Ordering::SeqCst);
            }
        });

        let s2 = Arc::clone(&slot);
        let w2 = Arc::clone(&winners);
        let t2 = thread::spawn(move || {
            if s2.try_acquire_pr().is_ok() {
                w2.fetch_add(1, Ordering::SeqCst);
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(winners.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn loom_error_state_blocks_re_enable_across_threads() {
    loom::model(|| {
        let slot = Arc::new(AtomicFpgaSlotState::new(4));
        let s1 = Arc::clone(&slot);
        let t1 = thread::spawn(move || {
            s1.latch_error();
        });

        let s2 = Arc::clone(&slot);
        let t2 = thread::spawn(move || {
            let _ = s2.try_enable_bridge();
        });

        t1.join().unwrap();
        t2.join().unwrap();
        let final_word = slot.load();
        assert_ne!(final_word & SLOT_ERROR_BIT, 0);
        assert_ne!(final_word & SLOT_DECOUPLED_BIT, 0);
        assert!(slot.try_enable_bridge().is_err());
    });
}
