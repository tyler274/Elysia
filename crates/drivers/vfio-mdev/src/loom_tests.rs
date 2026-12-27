// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom DPOR concurrency proofs for `AtomicMdevLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicMdevLatch;

#[test]
fn loom_fault_absorbing_under_epoch_bump() {
    loom::model(|| {
        let latch = Arc::new(AtomicMdevLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_fault());
        let t2 = thread::spawn(move || l2.bump_epoch());
        t1.join().unwrap();
        t2.join().unwrap();
        let (faulted, epoch) = latch.snapshot();
        assert!(faulted);
        assert!(epoch >= 2);
    });
}

#[test]
fn loom_concurrent_epoch_bumps() {
    loom::model(|| {
        let latch = Arc::new(AtomicMdevLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.bump_epoch());
        let t2 = thread::spawn(move || l2.bump_epoch());
        t1.join().unwrap();
        t2.join().unwrap();
        let (faulted, epoch) = latch.snapshot();
        assert!(!faulted);
        assert_eq!(epoch, 2);
    });
}
