//! Exhaustive Loom concurrency tests for `WakerRing`, `TokioRtBridge`, and
//! concurrent wake-vs-poll / PIP boost-restore ordering (`DAB-759`).

use super::bridge::{BridgeMessage, TokioRtBridge};
use super::pip::{PipAcquire, PipLockId, PipLockTable};
use super::waker::WakerRing;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;

#[test]
fn loom_waker_ring_concurrent_wake_vs_drain_no_lost_wakeup() {
    loom::model(|| {
        let ring = Arc::new(WakerRing::new());
        let observed = Arc::new(AtomicUsize::new(0));

        let r_prod = Arc::clone(&ring);
        let producer = thread::spawn(move || {
            let first = r_prod.wake_with_gen(3, 1);
            let second = r_prod.wake_with_gen(3, 1);
            assert!(first || !second);
        });

        let r_cons = Arc::clone(&ring);
        let obs_cons = Arc::clone(&observed);
        let consumer = thread::spawn(move || {
            if r_cons.take_slot_wake(3) {
                obs_cons.fetch_add(1, Ordering::Relaxed);
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();

        // Final drain must catch any wakeup that landed after the consumer cleared slot 3.
        if ring.take_slot_wake(3) {
            observed.fetch_add(1, Ordering::Relaxed);
        }
        assert!(observed.load(Ordering::Relaxed) >= 1);
        assert_eq!(ring.pending_mask() & (1u64 << 3), 0);
    });
}

#[test]
fn loom_tokio_rt_bridge_spsc_preserves_order_and_data() {
    loom::model(|| {
        let bridge = Arc::new(TokioRtBridge::<4>::new());

        let b_prod = Arc::clone(&bridge);
        let producer = thread::spawn(move || {
            assert!(b_prod.try_push(BridgeMessage::new(1, 0, 10, 100)).is_ok());
            assert!(b_prod.try_push(BridgeMessage::new(2, 1, 11, 200)).is_ok());
        });

        let b_cons = Arc::clone(&bridge);
        let consumer = thread::spawn(move || {
            let mut got = [0u32; 2];
            let mut count = 0usize;
            for _ in 0..2 {
                if let Some(m) = b_cons.try_pop() {
                    got[count] = m.seq;
                    assert_eq!(m.payload_ns, if m.seq == 10 { 100 } else { 200 });
                    count += 1;
                }
            }
            (got, count)
        });

        producer.join().unwrap();
        let (mut got, mut count) = consumer.join().unwrap();
        while let Some(m) = bridge.try_pop() {
            got[count] = m.seq;
            assert_eq!(m.payload_ns, if m.seq == 10 { 100 } else { 200 });
            count += 1;
        }
        assert_eq!(count, 2);
        assert_eq!(got, [10, 11]);
    });
}

#[test]
fn loom_wake_during_poll_and_pip_boost_visibility() {
    loom::model(|| {
        let ring = Arc::new(WakerRing::new());
        let done = Arc::new(AtomicBool::new(false));
        let holder_prio = Arc::new(AtomicUsize::new(1));

        // Holder runs PIP acquire/release around a non-atomic critical section.
        let r_h = Arc::clone(&ring);
        let d_h = Arc::clone(&done);
        let p_h = Arc::clone(&holder_prio);
        let holder = thread::spawn(move || {
            let mut tbl = PipLockTable::<4, 2>::new();
            let base = [1u8, 5];
            let mut eff = [1u8, 5];
            let lid = PipLockId(0);
            assert_eq!(
                tbl.try_lock(lid, 0, &base, &mut eff),
                Ok(PipAcquire::Acquired)
            );
            assert_eq!(
                tbl.try_lock(lid, 1, &base, &mut eff),
                Ok(PipAcquire::Contended { holder: 0 })
            );
            // Priority inheritance boosts holder slot 0 to waiter slot 1's priority (5).
            assert_eq!(eff[0], 5);
            let woke_task = tbl.unlock(lid, 0, &base, &mut eff).unwrap();
            assert_eq!(woke_task, Some(1));
            // Priority restored to base (1) on release.
            p_h.store(usize::from(eff[0]), Ordering::Release);
            let _ = r_h.wake_with_gen(1, 7);
            d_h.store(true, Ordering::Release);
        });

        let r_w = Arc::clone(&ring);
        let d_w = Arc::clone(&done);
        let waiter = thread::spawn(move || {
            let woke = r_w.take_slot_wake(1);
            let finished = d_w.load(Ordering::Acquire);
            (woke, finished)
        });

        holder.join().unwrap();
        let (woke, _) = waiter.join().unwrap();
        let leftover = ring.take_slot_wake(1);
        assert!(woke || leftover);
        assert_eq!(holder_prio.load(Ordering::Acquire), 1);
    });
}
