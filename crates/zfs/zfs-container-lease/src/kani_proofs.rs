//! Zero-`kani::assume` Kani CBMC harnesses for `zfs-container-lease`.

use crate::delegation::{DatasetQuota, MAX_DATASET_PATH_LEN, validate_dataset_rel_path};
use crate::lease::AtomicLeaseWord;
use crate::lease_fsm::{
    LeaseMode, LeaseState, lease_can_transition, lease_next_on_crash_recovery,
    lease_next_on_owner_exit,
};

#[kani::proof]
#[kani::unwind(10)]
fn kani_validate_dataset_rel_path_rejects_traversal_and_bad_bytes() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    if len <= 8 {
        let slice = &raw[..len];
        if validate_dataset_rel_path(slice).is_ok() {
            assert!(!slice.is_empty());
            assert!(slice.len() <= MAX_DATASET_PATH_LEN);
            assert!(slice[0] != b'/');
            assert!(slice[slice.len() - 1] != b'/');
            let mut i = 0usize;
            while i < slice.len() {
                let b = slice[i];
                assert!(
                    b.is_ascii_alphanumeric()
                        || b == b'/'
                        || b == b'.'
                        || b == b'_'
                        || b == b':'
                        || b == b'@'
                        || b == b'-'
                );
                i += 1;
            }
        }
    }
}

#[kani::proof]
fn kani_dataset_quota_never_overflows_or_exceeds_ceiling() {
    let ceiling: u64 = kani::any();
    let r1: u64 = kani::any();
    let r2: u64 = kani::any();

    if let Ok(mut quota) = DatasetQuota::new(ceiling) {
        assert!(ceiling > 0);
        if quota.try_reserve(r1).is_ok() {
            assert!(quota.used_bytes == r1);
            assert!(quota.used_bytes <= quota.quota_bytes);
            if quota.try_reserve(r2).is_ok() {
                assert!(quota.used_bytes <= quota.quota_bytes);
                assert!(quota.used_bytes == r1 + r2);
                assert!(quota.try_release(r2).is_ok());
                assert!(quota.used_bytes == r1);
            } else {
                assert!(quota.used_bytes == r1);
            }
        } else {
            assert!(quota.used_bytes == 0);
        }
    } else {
        assert!(ceiling == 0);
    }
}

#[kani::proof]
fn kani_lease_transitions_ephemeral_reaped_persistent_retained() {
    let mode_raw: u8 = kani::any();
    let state_raw: u8 = kani::any();
    let to_raw: u8 = kani::any();
    let refs: u32 = kani::any();

    if let (Some(mode), Some(state), Some(to)) = (
        LeaseMode::from_raw(mode_raw),
        LeaseState::from_raw(state_raw),
        LeaseState::from_raw(to_raw),
    ) {
        if matches!(state, LeaseState::Reaped) && !matches!(to, LeaseState::Reaped) {
            assert!(!lease_can_transition(mode, state, to));
        }

        let after_exit = lease_next_on_owner_exit(mode, state, refs);
        if matches!(state, LeaseState::Reaped) {
            assert!(matches!(after_exit, LeaseState::Reaped));
        }
        if matches!(mode, LeaseMode::Persistent) && matches!(state, LeaseState::Active) {
            assert!(matches!(after_exit, LeaseState::Retained));
        }
        if matches!(mode, LeaseMode::Ephemeral)
            && matches!(state, LeaseState::Active | LeaseState::OwnerDead)
            && refs == 0
        {
            assert!(matches!(after_exit, LeaseState::Reaping));
        }

        let after_crash = lease_next_on_crash_recovery(mode, state);
        if matches!(mode, LeaseMode::Ephemeral) && !matches!(state, LeaseState::Empty) {
            assert!(matches!(after_crash, LeaseState::Reaped));
        }
        if matches!(mode, LeaseMode::Persistent)
            && !matches!(state, LeaseState::Empty | LeaseState::Reaped)
        {
            assert!(matches!(after_crash, LeaseState::Retained));
        }
    }
}

#[kani::proof]
fn kani_atomic_lease_word_pack_unpack_roundtrip() {
    let mode_raw: u8 = kani::any();
    let state_raw: u8 = kani::any();
    let owner_dead: bool = kani::any();
    let refcount: u32 = kani::any();
    let generation: u32 = kani::any();

    if let (Some(mode), Some(state)) = (
        LeaseMode::from_raw(mode_raw),
        LeaseState::from_raw(state_raw),
    ) {
        let word = AtomicLeaseWord {
            state,
            mode,
            owner_dead,
            refcount,
            generation,
        };
        if let Ok(packed) = word.pack() {
            assert_eq!(AtomicLeaseWord::unpack(packed), Some(word));
        } else {
            assert!(refcount > crate::lease::MAX_ATOMIC_LEASE_REFS);
        }
    }
}

#[kani::proof]
fn kani_lease_epoch_pack_and_revoke_fail_closed() {
    use crate::lease::{LEASE_REVOKED_BIT, MAX_LEASE_EPOCH, check_lease_epoch_word};
    use crate::lease_fsm::LeaseError;

    let raw_state: u64 = kani::any();
    let expected: u64 = kani::any();
    let res = check_lease_epoch_word(raw_state, expected);

    if expected == 0 || expected > MAX_LEASE_EPOCH {
        assert_eq!(res, Err(LeaseError::StaleGeneration));
    } else if (raw_state & LEASE_REVOKED_BIT) != 0 {
        assert_eq!(res, Err(LeaseError::AlreadyDestroyed));
    } else if (raw_state & MAX_LEASE_EPOCH) != expected {
        assert_eq!(res, Err(LeaseError::StaleGeneration));
    } else {
        assert_eq!(res, Ok(()));
    }
}
