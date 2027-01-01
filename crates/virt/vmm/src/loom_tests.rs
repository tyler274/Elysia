use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::vcpu_sync::{NestedTlbCoordinator, VcpuRunCoordinator, VcpuState};

#[test]
fn loom_vcpu_concurrent_enter_exclusion() {
    loom::model(|| {
        let coord = Arc::new(VcpuRunCoordinator::new());
        let winners = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&coord);
        let w1 = Arc::clone(&winners);
        let t1 = thread::spawn(move || {
            if let Some(g) = c1.try_enter_guest() {
                w1.fetch_add(1, Ordering::AcqRel);
                c1.exit_guest(false, g);
                true
            } else {
                false
            }
        });

        let c2 = Arc::clone(&coord);
        let w2 = Arc::clone(&winners);
        let t2 = thread::spawn(move || {
            if let Some(g) = c2.try_enter_guest() {
                w2.fetch_add(1, Ordering::AcqRel);
                c2.exit_guest(false, g);
                true
            } else {
                false
            }
        });

        let a = t1.join().unwrap();
        let b = t2.join().unwrap();
        assert!(a || b);
        assert!(winners.load(Ordering::Acquire) >= 1);
        assert_eq!(coord.state(), VcpuState::Idle);
    });
}

#[test]
fn loom_vcpu_halt_vs_npt_kick_no_lost_wakeup() {
    loom::model(|| {
        let coord = Arc::new(VcpuRunCoordinator::new());
        let observed_gen = coord.try_enter_guest().unwrap();
        assert_eq!(observed_gen, 1);

        let c_vcpu = Arc::clone(&coord);
        let vcpu = thread::spawn(move || {
            c_vcpu.exit_guest(true, observed_gen);
        });

        let c_kick = Arc::clone(&coord);
        let kicker = thread::spawn(move || c_kick.bump_npt_and_kick());

        vcpu.join().unwrap();
        let new_gen = kicker.join().unwrap();
        assert_eq!(new_gen, 2);
        assert_eq!(coord.npt_generation(), 2);
        // Atomic (state, npt_gen) CAS ensures a concurrent NPT kick NEVER leaves
        // the vCPU stranded in `Halted`.
        assert_eq!(coord.state(), VcpuState::Idle);
    });
}

#[test]
fn loom_nested_l0_invalidation_vs_l2_entry_never_missed() {
    loom::model(|| {
        let coord = Arc::new(NestedTlbCoordinator::new());

        let c_vcpu = Arc::clone(&coord);
        let t_vcpu = thread::spawn(move || {
            let (observed_epoch, saw_flush) = c_vcpu.try_enter_l2().unwrap();
            let stale_on_exit = c_vcpu.exit_l2(observed_epoch);
            (observed_epoch, saw_flush, stale_on_exit)
        });

        let c_inv = Arc::clone(&coord);
        let t_inv = thread::spawn(move || c_inv.invalidate_l0_mapping());

        let (observed_epoch, saw_flush, stale_on_exit) = t_vcpu.join().unwrap();
        let new_epoch = t_inv.join().unwrap();

        assert_eq!(new_epoch, 2);
        assert_eq!(coord.l0_epoch(), 2);
        assert!(!coord.l2_active());
        // Either try_enter_l2 observed the invalidation (saw_flush && observed_epoch == 2),
        // OR invalidation happened while L2 was active/exited so exit_l2 saw stale OR
        // pending_flush remains true for the next L2 VMRUN!
        if observed_epoch == 2 {
            assert!(saw_flush);
            assert!(!stale_on_exit);
        } else {
            assert!(stale_on_exit || coord.pending_flush());
        }
    });
}

#[test]
fn loom_passthrough_fence_latch_revoke_before_free() {
    use crate::passthrough::PassthroughFenceLatch;

    loom::model(|| {
        let latch = Arc::new(PassthroughFenceLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let revoker = thread::spawn(move || {
            let e = l1.begin_revoke();
            assert!(!l1.is_safe_to_free());
            let _ = l1.ack_epoch(e);
            e
        });
        let observer = thread::spawn(move || {
            let (e1, r1) = l2.snapshot();
            if e1 == 0 {
                assert!(!r1);
            }
            let safe = l2.is_safe_to_free();
            let (e2, r2) = l2.snapshot();
            assert!(e2 >= e1);
            if safe {
                assert!(e2 >= 1 && r2);
            }
        });

        let e = revoker.join().unwrap();
        observer.join().unwrap();
        assert_eq!(e, 1);
        assert!(latch.is_safe_to_free());
    });
}

#[test]
fn loom_pvclock_seqlock_and_monotonic_watermark() {
    use loom::sync::atomic::AtomicU64;

    loom::model(|| {
        let seq = Arc::new(AtomicUsize::new(0));
        let tsc_ts = Arc::new(AtomicU64::new(100));
        let sys_ns = Arc::new(AtomicU64::new(1000));
        let watermark = Arc::new(AtomicU64::new(1000));

        // Writer updates (tsc_ts, sys_ns) under seqlock odd->even protocol.
        let s_w = Arc::clone(&seq);
        let t_w = Arc::clone(&tsc_ts);
        let n_w = Arc::clone(&sys_ns);
        let writer = thread::spawn(move || {
            s_w.store(1, Ordering::Release);
            t_w.store(200, Ordering::Release);
            n_w.store(2000, Ordering::Release);
            s_w.store(2, Ordering::Release);
        });

        // Reader retries up to 4 times; any consistent even snapshot must be untorn.
        let s_r = Arc::clone(&seq);
        let t_r = Arc::clone(&tsc_ts);
        let n_r = Arc::clone(&sys_ns);
        let wm_r = Arc::clone(&watermark);
        let reader = thread::spawn(move || {
            for _ in 0..4 {
                let v1 = s_r.load(Ordering::Acquire);
                if (v1 & 1) != 0 {
                    continue;
                }
                let t = t_r.load(Ordering::Acquire);
                let n = n_r.load(Ordering::Acquire);
                let v2 = s_r.load(Ordering::Acquire);
                if v1 == v2 && (v1 & 1) == 0 {
                    // Untorn pair invariant: (100, 1000) or (200, 2000).
                    assert!((t == 100 && n == 1000) || (t == 200 && n == 2000));
                    let mut cur = wm_r.load(Ordering::Acquire);
                    while n > cur {
                        match wm_r.compare_exchange_weak(
                            cur,
                            n,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                    assert!(wm_r.load(Ordering::Acquire) >= n);
                    return;
                }
            }
        });

        writer.join().unwrap();
        reader.join().unwrap();
        assert!(watermark.load(Ordering::Acquire) >= 1000);
    });
}

#[test]
fn loom_gsi_pending_no_lost_interrupt() {
    use crate::eventfd::GsiPendingBitmap;

    loom::model(|| {
        let map = Arc::new(GsiPendingBitmap::new());
        let m1 = Arc::clone(&map);
        let m2 = Arc::clone(&map);
        let t1 = thread::spawn(move || {
            assert!(m1.assert_gsi(4));
        });
        let t2 = thread::spawn(move || {
            assert!(m2.assert_gsi(11));
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let first = map.take_next_gsi();
        let second = map.take_next_gsi();
        assert_eq!(first, Some(4));
        assert_eq!(second, Some(11));
        assert_eq!(map.take_next_gsi(), None);
    });
}

#[test]
fn loom_mutual_simultaneous_ipi_deadlock_free() {
    use crate::vcpu_sync::VcpuIrqMailbox;

    loom::model(|| {
        let mb0 = Arc::new(VcpuIrqMailbox::new());
        let mb1 = Arc::new(VcpuIrqMailbox::new());
        let c0 = Arc::new(VcpuRunCoordinator::new());
        let c1 = Arc::new(VcpuRunCoordinator::new());

        let m1_tx = Arc::clone(&mb1);
        let c1_tx = Arc::clone(&c1);
        let m0_rx = Arc::clone(&mb0);
        let t0 = thread::spawn(move || {
            let _ = m1_tx.post_vector(0x40);
            let _ = c1_tx.kick_for_irq();
            m0_rx.take_highest_vector()
        });

        let m0_tx = Arc::clone(&mb0);
        let c0_tx = Arc::clone(&c0);
        let m1_rx = Arc::clone(&mb1);
        let t1 = thread::spawn(move || {
            let _ = m0_tx.post_vector(0x41);
            let _ = c0_tx.kick_for_irq();
            m1_rx.take_highest_vector()
        });

        let r0 = t0.join().unwrap();
        let r1 = t1.join().unwrap();
        let final0 = r0.or_else(|| mb0.take_highest_vector());
        let final1 = r1.or_else(|| mb1.take_highest_vector());
        assert_eq!(final0, Some(0x41));
        assert_eq!(final1, Some(0x40));
        assert_eq!(c0.state(), VcpuState::Idle);
        assert_eq!(c1.state(), VcpuState::Idle);
    });
}

#[test]
fn loom_post_vector_kick_vs_hlt_exit_no_lost_wakeup() {
    use crate::vcpu_sync::VcpuIrqMailbox;

    loom::model(|| {
        let coord = Arc::new(VcpuRunCoordinator::new());
        let mb = Arc::new(VcpuIrqMailbox::new());
        let observed_gen = coord.try_enter_guest_on_cpu(0).unwrap();

        let c_vcpu = Arc::clone(&coord);
        let vcpu = thread::spawn(move || {
            c_vcpu.exit_guest(true, observed_gen);
        });

        let c_tx = Arc::clone(&coord);
        let m_tx = Arc::clone(&mb);
        let sender = thread::spawn(move || {
            assert!(m_tx.post_vector(0x31));
            c_tx.kick_for_irq()
        });

        vcpu.join().unwrap();
        let kicked = sender.join().unwrap();
        if let Some(cpu) = kicked {
            assert_eq!(cpu, 0);
        }
        // Atomic (state, gen) CAS guarantees the vCPU is never stranded in Halted.
        assert_eq!(coord.state(), VcpuState::Idle);
        assert!(coord.try_enter_guest_on_cpu(0).is_some());
        assert_eq!(mb.take_highest_vector(), Some(0x31));
    });
}

#[test]
fn loom_concurrent_init_and_sipi_ordering() {
    use crate::vcpu_sync::{PendingCtrl, VcpuIrqMailbox};

    loom::model(|| {
        let mb = Arc::new(VcpuIrqMailbox::new());
        let m_init = Arc::clone(&mb);
        let m_sipi = Arc::clone(&mb);

        let t_init = thread::spawn(move || {
            m_init.post_init();
        });
        let t_sipi = thread::spawn(move || {
            m_sipi.post_sipi(0x08);
        });

        t_init.join().unwrap();
        t_sipi.join().unwrap();

        assert_eq!(
            mb.drain_ctrl(),
            PendingCtrl {
                nmi: false,
                init: true,
                sipi_vector: Some(0x08),
            }
        );
        assert_eq!(mb.drain_ctrl(), PendingCtrl::default());
    });
}
