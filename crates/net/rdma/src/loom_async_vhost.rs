// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom exhaustive DPOR models for [`crate::async_vhost::RdmaUringRing`] and
//! revoke-before-free [`crate::async_vhost::InflightUringOp`] lifetimes.

extern crate alloc;

use crate::RdmaError;
use crate::async_vhost::{
    RdmaUringCqe, RdmaUringOp, RdmaUringRing, RdmaUringSqe, URING_CQE_F_ZERO_COPY,
    URING_SQE_FIXED_BUFFER, submit_zero_copy_op,
};
use crate::handle::Key;
use crate::pin::{DmaGate, PinPhase};
use loom::sync::Arc;
use loom::thread;

/// Producer publishes two zero-copy CQEs while consumer drains them concurrently:
/// strict FIFO ordering, zero lost completions, zero torn payloads.
#[test]
fn loom_uring_ring_spsc_fifo_and_no_loss() {
    loom::model(|| {
        let ring = Arc::new(RdmaUringRing::<2>::new());
        let prod = Arc::clone(&ring);
        let cons = Arc::clone(&ring);

        let t1 = thread::spawn(move || {
            for seq in 1u64..=2 {
                let cqe = RdmaUringCqe {
                    user_data: seq * 100,
                    res: seq as i32 * 4096,
                    flags: URING_CQE_F_ZERO_COPY,
                };
                while prod.try_push(cqe).is_err() {
                    thread::yield_now();
                }
            }
        });

        let t2 = thread::spawn(move || {
            let mut seen = [0u64; 2];
            let mut idx = 0usize;
            while idx < 2 {
                if let Some(cqe) = cons.try_pop() {
                    assert_eq!(cqe.res, (idx as i32 + 1) * 4096);
                    assert_eq!(cqe.flags, URING_CQE_F_ZERO_COPY);
                    seen[idx] = cqe.user_data;
                    idx += 1;
                } else {
                    thread::yield_now();
                }
            }
            seen
        });

        t1.join().unwrap();
        let seen = t2.join().unwrap();
        assert_eq!(seen, [100, 200]);
        assert!(ring.is_empty());
    });
}

/// Async zero-copy `io_uring` op races with MR deregistration (`revoke`).
/// The DMA gate cannot quiesce or release until the op publishes its CQE and
/// drops its ticket; if revoke wins first, submission fails closed.
#[test]
fn loom_uring_op_holds_dma_ticket_until_cqe_published() {
    loom::model(|| {
        let gate = alloc::sync::Arc::new(DmaGate::new());
        gate.complete_map().unwrap();
        let ring = Arc::new(RdmaUringRing::<2>::new());

        let worker_gate = alloc::sync::Arc::clone(&gate);
        let worker_ring = Arc::clone(&ring);
        let worker = thread::spawn(move || {
            let sqe = RdmaUringSqe {
                user_data: 0xABCD,
                op: RdmaUringOp::PostSend,
                flags: URING_SQE_FIXED_BUFFER,
                queue_num: 1,
                lkey: Key(1),
                buf_index: 0,
                len: 4096,
            };
            if let Ok(op) = submit_zero_copy_op(sqe, &worker_gate) {
                assert!(worker_gate.phase() < PinPhase::Quiesced);
                op.complete(&worker_ring, Ok(4096)).unwrap();
                true
            } else {
                false
            }
        });

        assert!(gate.revoke());
        gate.complete_unmap().unwrap();
        loop {
            match gate.try_quiesce() {
                Ok(()) => break,
                Err(RdmaError::Busy) => thread::yield_now(),
                Err(err) => panic!("unexpected quiesce error {err:?}"),
            }
        }
        gate.release().unwrap();
        let submitted = worker.join().unwrap();
        if submitted {
            let cqe = ring.try_pop().expect("CQE must be visible before release");
            assert_eq!(cqe.user_data, 0xABCD);
            assert_eq!(cqe.res, 4096);
            assert_eq!(cqe.flags, URING_CQE_F_ZERO_COPY);
        } else {
            assert!(ring.is_empty());
        }
        assert_eq!(gate.inflight(), 0);
        assert_eq!(gate.phase(), PinPhase::Released);
    });
}
