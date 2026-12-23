// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom DPOR concurrency models for `SyncCloseRing` submit/close/complete races.

use loom::sync::Arc;
use loom::thread;

use crate::uring74::ring_close::{ClosePhase, SyncCloseRing};

#[test]
fn loom_submit_vs_begin_close_never_leaks_or_reclaims_early() {
    loom::model(|| {
        let ring = Arc::new(SyncCloseRing::new(2));
        let r1 = Arc::clone(&ring);
        let r2 = Arc::clone(&ring);

        let submitter = thread::spawn(move || r1.try_submit().is_ok());
        let closer = thread::spawn(move || r2.begin_close());

        let submitted = submitter.join().unwrap();
        let (close_phase, seen_inflight) = closer.join().unwrap();

        if submitted {
            // If submission won before close, drain it and verify reclaim succeeds only after drain.
            if matches!(close_phase, ClosePhase::Closing) {
                assert_eq!(seen_inflight, 1);
                assert!(ring.try_reclaim().is_err());
            }
            assert_eq!(ring.complete_one(), Ok((ClosePhase::Closed, 0)));
        } else {
            assert_eq!(close_phase, ClosePhase::Closed);
            assert_eq!(seen_inflight, 0);
        }
        assert_eq!(ring.try_reclaim(), Ok(()));
    });
}

#[test]
fn loom_concurrent_completions_drain_exactly_once() {
    loom::model(|| {
        let ring = Arc::new(SyncCloseRing::new(2));
        assert_eq!(ring.try_submit(), Ok(1));
        assert_eq!(ring.try_submit(), Ok(2));
        assert_eq!(ring.begin_close(), (ClosePhase::Closing, 2));

        let r1 = Arc::clone(&ring);
        let r2 = Arc::clone(&ring);
        let t1 = thread::spawn(move || r1.complete_one());
        let t2 = thread::spawn(move || r2.complete_one());

        assert!(t1.join().unwrap().is_ok());
        assert!(t2.join().unwrap().is_ok());
        assert_eq!(ring.snapshot(), (ClosePhase::Closed, 0));
        assert_eq!(ring.try_reclaim(), Ok(()));
    });
}
