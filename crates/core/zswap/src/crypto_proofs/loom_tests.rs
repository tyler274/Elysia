//! Loom DPOR concurrency models for [`SlabSlot`] and [`EphemeralNonceGen`].

use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::crypto_proofs::slab_slot::{SlabError, SlabSlot};
use crate::crypto_proofs::swap_crypto::EphemeralNonceGen;

/// Proves concurrent `try_free` racing with `try_pin` preserves pin safety:
/// if pinned first, free fails with `Pinned`; if freed first, pin fails with `StaleOrFreed`.
#[test]
fn loom_slab_slot_pin_vs_free_safe() {
    loom::model(|| {
        let slot = Arc::new(SlabSlot::new());
        let h = slot.try_alloc().expect("alloc");

        let s1 = Arc::clone(&slot);
        let t_pin = thread::spawn(move || s1.try_pin(h));

        let s2 = Arc::clone(&slot);
        let t_free = thread::spawn(move || s2.try_free(h));

        let pin_res = t_pin.join().unwrap();
        let free_res = t_free.join().unwrap();

        let (live, pinned, cur_gen) = slot.snapshot();
        assert_eq!(cur_gen, h.generation);
        match (pin_res, free_res) {
            (Ok(()), Err(SlabError::Pinned)) => {
                assert!(live && pinned);
                assert!(slot.unpin(h).is_ok());
                assert!(slot.try_free(h).is_ok());
            }
            (Err(SlabError::StaleOrFreed), Ok(())) => {
                assert!(!live && !pinned);
                assert_eq!(slot.try_free(h), Err(SlabError::StaleOrFreed));
            }
            other => panic!("invalid pin/free interleaving: {other:?}"),
        }
    });
}

/// Proves two threads racing on `next_unique_nonce` always receive strictly
/// distinct nonces (`1` and `2`, never duplicated).
#[test]
fn loom_ephemeral_nonce_gen_strictly_unique() {
    loom::model(|| {
        let nonce_gen = Arc::new(EphemeralNonceGen::new(9));
        let seen_mask = Arc::new(AtomicUsize::new(0));

        let g1 = Arc::clone(&nonce_gen);
        let m1 = Arc::clone(&seen_mask);
        let t1 = thread::spawn(move || {
            let n = g1.next_unique_nonce().expect("n1");
            assert!(n == 1 || n == 2);
            let prev = m1.fetch_or(1 << n, Ordering::AcqRel);
            assert_eq!(prev & (1 << n), 0);
        });

        let g2 = Arc::clone(&nonce_gen);
        let m2 = Arc::clone(&seen_mask);
        let t2 = thread::spawn(move || {
            let n = g2.next_unique_nonce().expect("n2");
            assert!(n == 1 || n == 2);
            let prev = m2.fetch_or(1 << n, Ordering::AcqRel);
            assert_eq!(prev & (1 << n), 0);
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(seen_mask.load(Ordering::Acquire), 0b110);
    });
}
