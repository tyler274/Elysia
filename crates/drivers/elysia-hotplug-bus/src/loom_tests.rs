//! Exhaustive Loom DPOR concurrency tests for [`AtomicBusHotplugLatch`]
//! (`DAB-1429`, `M23.2`).

use crate::latch::{AtomicBusHotplugLatch, HotplugLatchState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_drain_vs_surprise_remove_never_loses_surprise() {
    loom::model(|| {
        let latch = Arc::new(AtomicBusHotplugLatch::new());
        let ep = latch.mark_online().unwrap();

        let l_drain = Arc::clone(&latch);
        let l_surp = Arc::clone(&latch);
        let l_obs = Arc::clone(&latch);

        let t_drain = thread::spawn(move || l_drain.begin_drain(ep));
        let t_surp = thread::spawn(move || l_surp.trip_surprise_remove());
        let t_obs = thread::spawn(move || l_obs.snapshot());

        let r_drain = t_drain.join().unwrap();
        let r_surp = t_surp.join().unwrap();
        let (seen_st, seen_ep) = t_obs.join().unwrap();

        assert_eq!(r_surp, Ok(ep + 1));
        assert_eq!(latch.snapshot(), (HotplugLatchState::SurpriseLost, ep + 1));
        if seen_st == HotplugLatchState::SurpriseLost {
            assert_eq!(seen_ep, ep + 1);
        } else {
            assert_eq!(seen_ep, ep);
        }
        if r_drain.is_err() {
            assert!(seen_st != HotplugLatchState::Draining);
        }
    });
}

#[test]
fn loom_double_begin_revoke_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicBusHotplugLatch::new());
        let _ = latch.mark_online().unwrap();
        let surp_ep = latch.trip_surprise_remove().unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.begin_revoke());
        let t2 = thread::spawn(move || l2.begin_revoke());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(latch.snapshot(), (HotplugLatchState::Revoking, surp_ep + 1));
    });
}
