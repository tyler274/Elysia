// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom DPOR concurrency models for lock-free `CqQpRing` polling and
//! `QpTransitionGuard` state transitions.

use loom::sync::Arc;
use loom::thread;

use crate::rdma_nvirt_oracle::rdma_oracle::{CqQpRing, QpState, QpTransitionGuard};

#[test]
fn loom_cq_qp_ring_spsc_fifo_no_loss() {
    loom::model(|| {
        let ring = Arc::new(CqQpRing::<2>::new());
        let prod = Arc::clone(&ring);
        let cons = Arc::clone(&ring);

        let t1 = thread::spawn(move || {
            let mut next = 1usize;
            while next <= 2 {
                if prod.try_push(next) {
                    next += 1;
                } else {
                    thread::yield_now();
                }
            }
        });

        let t2 = thread::spawn(move || {
            let mut seen = [0usize; 2];
            let mut idx = 0usize;
            while idx < 2 {
                if let Some(v) = cons.try_pop() {
                    seen[idx] = v;
                    idx += 1;
                } else {
                    thread::yield_now();
                }
            }
            seen
        });

        t1.join().unwrap();
        let seen = t2.join().unwrap();
        assert_eq!(seen, [1, 2]);
        assert!(ring.is_empty());
    });
}

#[test]
fn loom_qp_transition_guard_err_is_absorbing() {
    loom::model(|| {
        let guard = Arc::new(QpTransitionGuard::new(QpState::Init));
        let g1 = Arc::clone(&guard);
        let g2 = Arc::clone(&guard);

        let t1 = thread::spawn(move || g1.try_transition(QpState::Rtr));
        let t2 = thread::spawn(move || g2.try_transition(QpState::Err));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        // Err always succeeds from Init or Rtr.
        assert_eq!(r2, Ok(QpState::Err));
        // If Err won first, Rtr must have been rejected with Err state.
        if r1.is_err() {
            assert_eq!(r1, Err(QpState::Err));
        }
        assert_eq!(guard.current(), QpState::Err);
        assert_eq!(guard.try_transition(QpState::Rts), Err(QpState::Err));
    });
}
