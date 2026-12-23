//! Exhaustive Loom DPOR tests for `elysian-vmm-cow-oracle`.
//!
//! Run with:
//! `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --manifest-path crates/elysian-vmm-cow-oracle/Cargo.toml --release --lib loom_tests`

use loom::sync::{Arc, Mutex};
use loom::thread;

use crate::cow_oracle::cow_checkpoint::CowEpochTable;
use crate::cow_oracle::svm_oracle::{FolioDomain, GuestMemfdFolio};

#[test]
fn loom_cow_epoch_concurrent_snapshot_and_release_balances() {
    loom::model(|| {
        let shared = Arc::new(Mutex::new(CowEpochTable::<2>::new()));

        let s1 = Arc::clone(&shared);
        let t1 = thread::spawn(move || {
            {
                let mut t = s1.lock().unwrap();
                let _ = t.snapshot(0).unwrap();
            }
            {
                let mut t = s1.lock().unwrap();
                let _ = t.release(0).unwrap();
            }
        });

        let s2 = Arc::clone(&shared);
        let t2 = thread::spawn(move || {
            {
                let mut t = s2.lock().unwrap();
                let _ = t.snapshot(0).unwrap();
            }
            {
                let mut t = s2.lock().unwrap();
                let _ = t.release(0).unwrap();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let t = shared.lock().unwrap();
        assert_eq!(t.refcount(0), Some(0));
        assert_eq!(t.active_epoch(), 2);
    });
}

#[test]
fn loom_guest_memfd_conversion_never_skips_scrub_barrier() {
    loom::model(|| {
        let shared = Arc::new(Mutex::new(GuestMemfdFolio::new_private()));

        let s1 = Arc::clone(&shared);
        let t1 = thread::spawn(move || {
            let mut f = s1.lock().unwrap();
            if f.begin_zero_scrub().is_ok() {
                let _ = f.finish_zero_scrub();
                let _ = f.commit_domain(FolioDomain::Shared);
            }
        });

        let s2 = Arc::clone(&shared);
        let t2 = thread::spawn(move || {
            let mut f = s2.lock().unwrap();
            // Attempting commit while Private/unscrubbed MUST fail.
            if f.domain() != FolioDomain::Zeroing || !f.is_scrubbed() {
                assert!(f.commit_domain(FolioDomain::Shared).is_err());
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let f = shared.lock().unwrap();
        assert_eq!(f.domain(), FolioDomain::Shared);
        assert!(f.is_scrubbed());
        assert_eq!(f.generation(), 1);
    });
}
