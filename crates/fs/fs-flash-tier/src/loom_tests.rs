// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom DPOR concurrency proofs for [`crate::arc_mglru::AtomicPressureBudget`]
//! and [`crate::p2p_stream::AtomicP2pEpochFence`].

use loom::sync::Arc;
use loom::thread;

use crate::arc_mglru::AtomicPressureBudget;
use crate::p2p_stream::AtomicP2pEpochFence;

#[test]
fn loom_p2p_fence_rejects_pin_after_commit_and_drains_once() {
    loom::model(|| {
        let fence = Arc::new(AtomicP2pEpochFence::new());
        assert!(fence.try_pin());

        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let committer = thread::spawn(move || {
            f1.begin_commit();
            let d1 = f1.try_complete_drain();
            (d1, f1.try_pin())
        });
        let releaser = thread::spawn(move || {
            assert!(f2.try_unpin());
            f2.try_complete_drain()
        });

        let (c_done, late_pin) = committer.join().unwrap();
        let r_done = releaser.join().unwrap();
        assert!(!late_pin);
        let total_done = u8::from(c_done) + u8::from(r_done) + u8::from(fence.try_complete_drain());
        assert_eq!(total_done, 1);
    });
}

#[test]
fn loom_p2p_fence_concurrent_pin_unpin_conserves_zero() {
    loom::model(|| {
        let fence = Arc::new(AtomicP2pEpochFence::new());
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let t1 = thread::spawn(move || {
            if f1.try_pin() {
                assert!(f1.try_unpin());
            }
        });
        let t2 = thread::spawn(move || {
            if f2.try_pin() {
                assert!(f2.try_unpin());
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(fence.snapshot(), (0, false, false));
    });
}

#[test]
fn loom_pressure_budget_concurrent_pin_never_exceeds_resident() {
    loom::model(|| {
        let budget = Arc::new(AtomicPressureBudget::new(4));
        assert!(budget.try_reserve_resident(2));

        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);
        let t1 = thread::spawn(move || b1.try_acquire_pin(2));
        let t2 = thread::spawn(move || b2.try_acquire_pin(2));

        let ok1 = t1.join().unwrap();
        let ok2 = t2.join().unwrap();
        assert_eq!(u8::from(ok1) + u8::from(ok2), 1);
        let (res, pin) = budget.snapshot();
        assert_eq!(res, 2);
        assert_eq!(pin, 2);
    });
}

#[test]
fn loom_pressure_budget_concurrent_reserve_respects_capacity() {
    loom::model(|| {
        let budget = Arc::new(AtomicPressureBudget::new(3));
        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);
        let t1 = thread::spawn(move || b1.try_reserve_resident(2));
        let t2 = thread::spawn(move || b2.try_reserve_resident(2));

        let ok1 = t1.join().unwrap();
        let ok2 = t2.join().unwrap();
        assert_eq!(u8::from(ok1) + u8::from(ok2), 1);
        let (res, pin) = budget.snapshot();
        assert_eq!(res, 2);
        assert_eq!(pin, 0);
    });
}
