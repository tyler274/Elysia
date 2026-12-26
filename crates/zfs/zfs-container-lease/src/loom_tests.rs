//! Loom DPOR concurrency tests for `AtomicLeaseSlot`.

use crate::lease::AtomicLeaseSlot;
use crate::lease_fsm::{LeaseError, LeaseMode, LeaseState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_ephemeral_lease_owner_exit_vs_ref_release_reaps_exactly_once() {
    loom::model(|| {
        let slot = Arc::new(AtomicLeaseSlot::new_active(LeaseMode::Ephemeral, 1));
        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);

        let t_exit = thread::spawn(move || {
            let _ = s1.notify_owner_exit(1);
            s1.try_complete_reap(1)
        });
        let t_rel = thread::spawn(move || {
            let _ = s2.release_ref(1);
            s2.try_complete_reap(1)
        });

        let w1 = t_exit.join().unwrap();
        let w2 = t_rel.join().unwrap();
        let final_reap = slot.try_complete_reap(1);
        let total_wins = usize::from(w1) + usize::from(w2) + usize::from(final_reap);
        assert_eq!(total_wins, 1);

        let snap = slot.snapshot();
        assert_eq!(snap.state, LeaseState::Reaped);
        assert_eq!(snap.refcount, 0);
        assert!(snap.owner_dead);
    });
}

#[test]
fn loom_persistent_lease_survives_owner_exit_and_crash_recovery() {
    loom::model(|| {
        let slot = Arc::new(AtomicLeaseSlot::new_active(LeaseMode::Persistent, 7));
        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);

        let t_exit = thread::spawn(move || s1.notify_owner_exit(7));
        let t_crash = thread::spawn(move || s2.recover_after_crash(7));

        assert_eq!(t_exit.join().unwrap(), Ok(LeaseState::Retained));
        assert_eq!(t_crash.join().unwrap(), Ok(LeaseState::Retained));
        assert!(!slot.try_complete_reap(7));

        let snap = slot.snapshot();
        assert_eq!(snap.state, LeaseState::Retained);
        assert_eq!(snap.mode, LeaseMode::Persistent);
    });
}

#[test]
fn loom_reaped_lease_rejects_stale_ref_acquire_and_resurrection() {
    loom::model(|| {
        let slot = Arc::new(AtomicLeaseSlot::new_active(LeaseMode::Ephemeral, 3));
        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);

        let t_crash = thread::spawn(move || s1.recover_after_crash(3));
        let t_acq = thread::spawn(move || s2.try_acquire_ref(3));

        assert_eq!(t_crash.join().unwrap(), Ok(LeaseState::Reaped));
        let acq = t_acq.join().unwrap();
        if let Err(err) = acq {
            assert_eq!(err, LeaseError::LeaseNotActive);
        }
        assert_eq!(slot.try_acquire_ref(3), Err(LeaseError::LeaseNotActive));
        assert_eq!(slot.snapshot().state, LeaseState::Reaped);
        assert_eq!(slot.snapshot().refcount, 0);
    });
}

#[test]
fn loom_lease_epoch_monotonic_and_absorbing_revoke() {
    use crate::lease::LeaseEpochGuard;

    loom::model(|| {
        let guard = Arc::new(LeaseEpochGuard::new());
        let g1 = Arc::clone(&guard);
        let g2 = Arc::clone(&guard);

        let t_adv = thread::spawn(move || g1.advance_epoch());
        let t_rev = thread::spawn(move || {
            g2.revoke();
        });

        let adv = t_adv.join().unwrap();
        t_rev.join().unwrap();
        match adv {
            Ok(e) => assert_eq!(e, 2),
            Err(err) => assert_eq!(err, LeaseError::AlreadyDestroyed),
        }
        assert!(guard.is_revoked());
        assert!(guard.current_epoch() >= 1);
        assert_eq!(guard.advance_epoch(), Err(LeaseError::AlreadyDestroyed));
        assert_eq!(
            guard.validate_lease_epoch(guard.current_epoch()),
            Err(LeaseError::AlreadyDestroyed)
        );
    });
}
