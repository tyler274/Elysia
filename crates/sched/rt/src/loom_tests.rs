//! Loom DPOR concurrency tests for `rt` (`AtomicPartitionBudget`).

use crate::RtError;
use crate::fault_policy::AtomicPartitionBudget;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_concurrent_consume_and_quarantine_latch() {
    loom::model(|| {
        let budget = Arc::new(AtomicPartitionBudget::new(100));
        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);

        let t1 = thread::spawn(move || b1.try_consume(40));
        let t2 = thread::spawn(move || {
            b2.quarantine();
            b2.try_consume(10)
        });

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(r2, Err(RtError::Quarantined));
        let (rem, quarantined) = budget.snapshot();
        assert!(quarantined);
        assert_eq!(rem, 0);
        if let Ok(left) = r1 {
            assert_eq!(left, 60);
        }
    });
}

#[test]
fn loom_concurrent_consume_and_replenish_preserves_non_negative_budget() {
    loom::model(|| {
        let budget = Arc::new(AtomicPartitionBudget::new(50));
        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);

        let t1 = thread::spawn(move || b1.try_consume(30));
        let t2 = thread::spawn(move || b2.replenish(80));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!(r1.is_ok());
        assert!(r2.is_ok());
        let (rem, quarantined) = budget.snapshot();
        assert!(!quarantined);
        assert!(rem == 50 || rem == 80);
    });
}

#[test]
fn loom_mif_barrier_releases_exactly_once() {
    use crate::multicore::{BarrierArrival, CoreMask, MifBarrier};

    loom::model(|| {
        let barrier = Arc::new(MifBarrier::new(CoreMask(0b11)).unwrap());
        let b0 = Arc::clone(&barrier);
        let b1 = Arc::clone(&barrier);

        let t0 = thread::spawn(move || b0.arrive(0, 0));
        let t1 = thread::spawn(move || b1.arrive(1, 0));

        let r0 = t0.join().unwrap();
        let r1 = t1.join().unwrap();
        let released = [r0, r1]
            .iter()
            .filter(|r| **r == BarrierArrival::Released)
            .count();
        assert_eq!(released, 1);
        assert!(r0 == BarrierArrival::Waiting || r1 == BarrierArrival::Waiting);
        assert_eq!(barrier.generation(), 1);
    });
}

#[test]
fn loom_mif_dispatcher_advances_generation_and_counts_overrun() {
    use crate::multicore::{
        BarrierArrival, CoreBinding, CoreMask, CoreWindow, MifDispatcher, MultiCoreSchedule,
    };
    use crate::partition::PartitionId;

    loom::model(|| {
        let sched = MultiCoreSchedule::new(
            1000,
            2,
            &[0, 500],
            &[
                CoreWindow {
                    partition: PartitionId(1),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(0).unwrap(),
                    start_ns: 0,
                    end_ns: 400,
                },
                CoreWindow {
                    partition: PartitionId(2),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(1).unwrap(),
                    start_ns: 0,
                    end_ns: 400,
                },
            ],
        )
        .unwrap();
        let disp = Arc::new(MifDispatcher::new(sched, 100).unwrap());
        let d0 = Arc::clone(&disp);
        let d1 = Arc::clone(&disp);

        let t0 = thread::spawn(move || d0.enter_barrier(0, 0, 620, 600));
        let t1 = thread::spawn(move || d1.enter_barrier(1, 0, 590, 600));

        let r0 = t0.join().unwrap();
        let r1 = t1.join().unwrap();
        assert_eq!(
            [r0, r1]
                .iter()
                .filter(|r| **r == BarrierArrival::Released)
                .count(),
            1
        );
        assert_eq!(disp.barrier_generation(), 1);
        assert_eq!(disp.overrun_count(), 1);
    });
}

#[test]
fn loom_wake_bitset_coalesces_concurrent_wakes() {
    use crate::rt_executor::{TaskSlot, WakeBitset};

    loom::model(|| {
        let bits = Arc::new(WakeBitset::new());
        let shared = TaskSlot::new(3).unwrap();
        let other = TaskSlot::new(7).unwrap();

        let b1 = Arc::clone(&bits);
        let b2 = Arc::clone(&bits);
        let t1 = thread::spawn(move || b1.wake(shared));
        let t2 = thread::spawn(move || {
            let fresh_shared = b2.wake(shared);
            let fresh_other = b2.wake(other);
            (fresh_shared, fresh_other)
        });

        let w1 = t1.join().unwrap();
        let (w2, w_other) = t2.join().unwrap();
        assert_ne!(w1, w2, "exactly one producer observes 0->1 for shared slot");
        assert!(w_other);

        let drained = bits.take_all();
        assert_eq!(drained, (1u64 << 3) | (1u64 << 7));
        assert_eq!(bits.take_all(), 0);
    });
}

#[test]
fn loom_wake_during_poll_prevents_lost_wakeup() {
    use crate::rt_executor::{TaskSlot, WakeBitset};
    use loom::sync::atomic::{AtomicBool, Ordering};

    loom::model(|| {
        let bits = Arc::new(WakeBitset::new());
        let parked = Arc::new(AtomicBool::new(false));
        let slot = TaskSlot::new(1).unwrap();

        let b_irq = Arc::clone(&bits);
        let irq = thread::spawn(move || {
            let _ = b_irq.wake(slot);
        });

        let b_exec = Arc::clone(&bits);
        let p_exec = Arc::clone(&parked);
        let exec = thread::spawn(move || {
            // Simulate finish_poll(): consume any mid-poll wake bit before parking.
            if !b_exec.take_slot(slot) {
                p_exec.store(true, Ordering::Release);
            }
        });

        irq.join().unwrap();
        exec.join().unwrap();

        // After both complete, either the executor stayed ready (never parked)
        // or the wake bit remains pending for the next sync_wakes().
        let stayed_ready = !parked.load(Ordering::Acquire);
        let wake_pending = bits.take_slot(slot);
        assert!(stayed_ready || wake_pending);
    });
}

#[test]
fn loom_concurrent_pip_boost_and_restore() {
    use crate::cbs::CbsParams;
    use crate::rt_executor::{LockOutcome, RtAsyncExecutor};
    use loom::sync::Mutex;

    loom::model(|| {
        let params = CbsParams {
            runtime_ns: 500,
            period_ns: 1_000,
        };
        let mut exec = RtAsyncExecutor::<4, 2>::new();
        let low = exec.spawn(10, params, 0).unwrap();
        let high = exec.spawn(80, params, 0).unwrap();
        assert_eq!(exec.try_lock(0, low), Ok(LockOutcome::Acquired));

        let shared = Arc::new(Mutex::new(exec));
        let s1 = Arc::clone(&shared);
        let s2 = Arc::clone(&shared);

        let t_high = thread::spawn(move || {
            let mut g = s1.lock().unwrap();
            let outcome = g.try_lock(0, high).unwrap();
            let eff = g.task_meta(low).unwrap().effective_priority;
            assert!(eff >= 10);
            if matches!(outcome, LockOutcome::Blocked { .. }) {
                assert_eq!(eff, 80);
            }
        });

        let t_low = thread::spawn(move || {
            let mut g = s2.lock().unwrap();
            let _ = g.unlock(0, low).unwrap();
            assert_eq!(g.task_meta(low).unwrap().effective_priority, 10);
        });

        t_high.join().unwrap();
        t_low.join().unwrap();

        let g = shared.lock().unwrap();
        assert_eq!(g.task_meta(low).unwrap().effective_priority, 10);
    });
}

#[test]
fn loom_arinc653_mif_barrier_releases_exactly_once() {
    use crate::arinc653::Arinc653Dispatcher;
    use crate::multicore::{BarrierArrival, CoreBinding, CoreMask, CoreWindow, MultiCoreSchedule};
    use crate::partition::PartitionId;

    loom::model(|| {
        let sched = MultiCoreSchedule::new(
            1000,
            2,
            &[0, 500],
            &[
                CoreWindow {
                    partition: PartitionId(1),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(0).unwrap(),
                    start_ns: 0,
                    end_ns: 400,
                },
                CoreWindow {
                    partition: PartitionId(2),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(1).unwrap(),
                    start_ns: 500,
                    end_ns: 900,
                },
            ],
        )
        .unwrap();
        let disp = Arc::new(Arinc653Dispatcher::new(sched).unwrap());
        let d0 = Arc::clone(&disp);
        let d1 = Arc::clone(&disp);

        let t0 = thread::spawn(move || d0.arrive_mif_barrier(0, 0));
        let t1 = thread::spawn(move || d1.arrive_mif_barrier(1, 0));

        let r0 = t0.join().unwrap();
        let r1 = t1.join().unwrap();
        let released = [r0, r1]
            .iter()
            .filter(|r| **r == BarrierArrival::Released)
            .count();
        assert_eq!(released, 1);
        assert_eq!(disp.barrier_generation(), 1);
    });
}
