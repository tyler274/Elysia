//! Wine / Linux `drivers/misc/ntsync.c` conformance tests covering the full
//! `<linux/ntsync.h>` contract across `SEM`, `MUTEX`, `EVENT`, `WAIT_ANY`,
//! `WAIT_ALL`, `ALERT`, `OWNER_DEAD` abandoned mutexes, and object lifetime.

use crate::NtsyncError;
use crate::device::{NtsyncDevice, WaitOutcome};
use crate::object::{ObjState, acquire_all};
use crate::uapi::{
    NTSYNC_IOC_CREATE_EVENT, NTSYNC_IOC_CREATE_MUTEX, NTSYNC_IOC_CREATE_SEM,
    NTSYNC_IOC_EVENT_PULSE, NTSYNC_IOC_EVENT_READ, NTSYNC_IOC_EVENT_RESET, NTSYNC_IOC_EVENT_SET,
    NTSYNC_IOC_MUTEX_KILL, NTSYNC_IOC_MUTEX_READ, NTSYNC_IOC_MUTEX_UNLOCK, NTSYNC_IOC_SEM_READ,
    NTSYNC_IOC_SEM_RELEASE, NTSYNC_IOC_WAIT_ALL, NTSYNC_IOC_WAIT_ANY, NTSYNC_MAX_WAIT_COUNT,
    NTSYNC_WAIT_REALTIME, NtsyncEventArgs, NtsyncMutexArgs, NtsyncSemArgs, NtsyncWaitArgs,
};

fn sem(count: u32, max: u32) -> ObjState {
    ObjState::new_sem(NtsyncSemArgs { count, max }).unwrap()
}

fn mutex(owner: u32, count: u32) -> ObjState {
    ObjState::new_mutex(NtsyncMutexArgs { owner, count }).unwrap()
}

fn event(manual: bool, signaled: bool) -> ObjState {
    ObjState::new_event(NtsyncEventArgs {
        manual: manual.into(),
        signaled: signaled.into(),
    })
}

const fn ok_at(index: u32) -> Option<WaitOutcome> {
    Some(WaitOutcome {
        index,
        ownerdead: false,
    })
}

const fn dead_at(index: u32) -> Option<WaitOutcome> {
    Some(WaitOutcome {
        index,
        ownerdead: true,
    })
}

#[test]
fn uapi_abi_layout_and_ioctl_numbers_match_linux() {
    assert_eq!(core::mem::size_of::<NtsyncSemArgs>(), 8);
    assert_eq!(core::mem::size_of::<NtsyncMutexArgs>(), 8);
    assert_eq!(core::mem::size_of::<NtsyncEventArgs>(), 8);
    assert_eq!(core::mem::size_of::<NtsyncWaitArgs>(), 40);
    assert_eq!(core::mem::align_of::<NtsyncWaitArgs>(), 8);
    assert_eq!(NTSYNC_MAX_WAIT_COUNT, 64);
    assert_eq!(NTSYNC_WAIT_REALTIME, 1);
    assert_eq!(NTSYNC_IOC_CREATE_SEM, 0x4008_4E80);
    assert_eq!(NTSYNC_IOC_SEM_RELEASE, 0xC004_4E81);
    assert_eq!(NTSYNC_IOC_WAIT_ANY, 0xC028_4E82);
    assert_eq!(NTSYNC_IOC_WAIT_ALL, 0xC028_4E83);
    assert_eq!(NTSYNC_IOC_CREATE_MUTEX, 0x4008_4E84);
    assert_eq!(NTSYNC_IOC_MUTEX_UNLOCK, 0xC008_4E85);
    assert_eq!(NTSYNC_IOC_MUTEX_KILL, 0x4004_4E86);
    assert_eq!(NTSYNC_IOC_CREATE_EVENT, 0x4008_4E87);
    assert_eq!(NTSYNC_IOC_EVENT_SET, 0x8004_4E88);
    assert_eq!(NTSYNC_IOC_EVENT_RESET, 0x8004_4E89);
    assert_eq!(NTSYNC_IOC_EVENT_PULSE, 0x8004_4E8A);
    assert_eq!(NTSYNC_IOC_SEM_READ, 0x8008_4E8B);
    assert_eq!(NTSYNC_IOC_MUTEX_READ, 0x8008_4E8C);
    assert_eq!(NTSYNC_IOC_EVENT_READ, 0x8008_4E8D);
}

#[test]
fn sem_zero_max_and_fifo_partial_release_and_overflow_atomicity() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 0)).unwrap();
    let w0 = dev.begin_wait(1, &[1], None, false).unwrap();
    assert_eq!(dev.outcome(w0), None);
    let r0 = dev.sem_release(1, 0).unwrap();
    assert_eq!(r0.value, 0);
    assert!(!r0.woke);
    assert_eq!(dev.sem_release(1, 1), Err(NtsyncError::Overflow));
    assert_eq!(dev.outcome(w0), None);
    assert_eq!(dev.end_wait(w0), None);

    dev.insert(2, sem(0, 4)).unwrap();
    let a = dev.begin_wait(10, &[2], None, false).unwrap();
    let b = dev.begin_wait(11, &[2], None, false).unwrap();
    let c = dev.begin_wait(12, &[2], None, false).unwrap();

    // Overflowing release must leave count untouched and wake nobody.
    assert_eq!(dev.sem_release(2, 5), Err(NtsyncError::Overflow));
    assert_eq!(dev.sem_read(2).unwrap(), NtsyncSemArgs { count: 0, max: 4 });
    assert_eq!(dev.outcome(a), None);
    assert_eq!(dev.outcome(b), None);
    assert_eq!(dev.outcome(c), None);

    // Release 2 wakes exact FIFO prefix [a, b], leaves c waiting.
    let r = dev.sem_release(2, 2).unwrap();
    assert_eq!(r.value, 0);
    assert!(r.woke);
    assert_eq!(dev.outcome(a), ok_at(0));
    assert_eq!(dev.outcome(b), ok_at(0));
    assert_eq!(dev.outcome(c), None);
    assert_eq!(dev.sem_read(2).unwrap().count, 0);

    // Release 3 wakes c and leaves count == 2.
    let r = dev.sem_release(2, 3).unwrap();
    assert_eq!(r.value, 0);
    assert!(r.woke);
    assert_eq!(dev.outcome(c), ok_at(0));
    assert_eq!(dev.sem_read(2).unwrap().count, 2);

    // Max boundary at u32::MAX must accept release(0) and reject release(1).
    dev.insert(3, sem(u32::MAX, u32::MAX)).unwrap();
    assert_eq!(dev.sem_release(3, 0).unwrap().value, u32::MAX);
    assert_eq!(dev.sem_release(3, 1), Err(NtsyncError::Overflow));
    assert_eq!(dev.sem_read(3).unwrap().count, u32::MAX);

    for w in [a, b, c] {
        dev.end_wait(w);
    }
    assert_eq!(dev.waiter_count(), 0);
}

#[test]
fn mutex_recursive_owner_bypasses_queued_waiter_until_final_unlock() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, mutex(7, 1)).unwrap();

    // Thread 8 queues ahead on mutex 1.
    let w8 = dev.begin_wait(8, &[1], None, false).unwrap();
    assert_eq!(dev.outcome(w8), None);

    // Owner 7 re-acquires recursively twice, bypassing waiter 8.
    let r1 = dev.begin_wait(7, &[1], None, false).unwrap();
    let r2 = dev.begin_wait(7, &[1], None, false).unwrap();
    assert_eq!(dev.end_wait(r1), ok_at(0));
    assert_eq!(dev.end_wait(r2), ok_at(0));
    assert_eq!(
        dev.mutex_read(1).unwrap(),
        (NtsyncMutexArgs { owner: 7, count: 3 }, false)
    );
    assert_eq!(dev.outcome(w8), None);

    // Non-owner and owner 0 cannot unlock or kill.
    assert_eq!(dev.mutex_unlock(1, 0), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.mutex_unlock(1, 8), Err(NtsyncError::NotOwner));
    assert_eq!(dev.mutex_kill(1, 0), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.mutex_kill(1, 8), Err(NtsyncError::NotOwner));

    // Intermediate unlocks return previous count and wake nobody.
    let u1 = dev.mutex_unlock(1, 7).unwrap();
    assert_eq!((u1.value, u1.woke), (3, false));
    assert_eq!(dev.outcome(w8), None);

    let u2 = dev.mutex_unlock(1, 7).unwrap();
    assert_eq!((u2.value, u2.woke), (2, false));
    assert_eq!(dev.outcome(w8), None);

    // Final unlock hands mutex to queued waiter 8.
    let u3 = dev.mutex_unlock(1, 7).unwrap();
    assert_eq!((u3.value, u3.woke), (1, true));
    assert_eq!(dev.end_wait(w8), ok_at(0));
    assert_eq!(
        dev.mutex_read(1).unwrap(),
        (NtsyncMutexArgs { owner: 8, count: 1 }, false)
    );
}

#[test]
fn mutex_owner_dead_read_persists_and_wakes_only_first_waiter() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, mutex(3, 4)).unwrap();

    let w1 = dev.begin_wait(11, &[1], None, false).unwrap();
    let w2 = dev.begin_wait(12, &[1], None, false).unwrap();
    assert_eq!(dev.outcome(w1), None);
    assert_eq!(dev.outcome(w2), None);

    // Killing at recursion depth > 1 abandons immediately and hands to w1.
    assert!(dev.mutex_kill(1, 3).unwrap().woke);
    assert_eq!(dev.outcome(w1), dead_at(0));
    assert_eq!(dev.outcome(w2), None);
    assert_eq!(
        dev.mutex_read(1).unwrap(),
        (
            NtsyncMutexArgs {
                owner: 11,
                count: 1
            },
            false
        )
    );

    // w1 unlocks; w2 receives clean ownership (ownerdead == false).
    assert!(dev.mutex_unlock(1, 11).unwrap().woke);
    assert_eq!(dev.end_wait(w1), dead_at(0));
    assert_eq!(dev.end_wait(w2), ok_at(0));
    assert_eq!(
        dev.mutex_read(1).unwrap(),
        (
            NtsyncMutexArgs {
                owner: 12,
                count: 1
            },
            false
        )
    );

    // No waiter queued: ownerdead persists across reads and rejects unlock/kill.
    assert!(!dev.mutex_kill(1, 12).unwrap().woke);
    for _ in 0..2 {
        assert_eq!(
            dev.mutex_read(1).unwrap(),
            (NtsyncMutexArgs { owner: 0, count: 0 }, true)
        );
    }
    assert_eq!(dev.mutex_unlock(1, 12), Err(NtsyncError::NotOwner));
    assert_eq!(dev.mutex_kill(1, 12), Err(NtsyncError::NotOwner));
    assert!(dev.mutex_read(1).unwrap().1);
}

#[test]
fn mutex_owner_dead_wait_all_preserves_on_failure_and_ors_multiple() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, mutex(2, 1)).unwrap();
    dev.insert(2, mutex(3, 1)).unwrap();
    dev.insert(3, event(false, false)).unwrap();
    dev.mutex_kill(1, 2).unwrap();
    dev.mutex_kill(2, 3).unwrap();

    // WAIT_ALL with unsignaled event must keep both mutexes abandoned.
    let w = dev.begin_wait(9, &[1, 2, 3], None, true).unwrap();
    assert_eq!(dev.outcome(w), None);
    assert!(dev.mutex_read(1).unwrap().1);
    assert!(dev.mutex_read(2).unwrap().1);

    // Signaling event completes WAIT_ALL with ownerdead == true and clears both.
    assert!(dev.event_set(3).unwrap().woke);
    assert_eq!(dev.end_wait(w), dead_at(0));
    assert_eq!(
        dev.mutex_read(1).unwrap(),
        (NtsyncMutexArgs { owner: 9, count: 1 }, false)
    );
    assert_eq!(
        dev.mutex_read(2).unwrap(),
        (NtsyncMutexArgs { owner: 9, count: 1 }, false)
    );
    assert_eq!(dev.event_read(3).unwrap().signaled, 0);

    // Same property on slice-level acquire_all with mixed objects.
    let mut states = [mutex(4, 1), sem(1, 1), event(false, false)];
    states[0].mutex_kill(4).unwrap();
    let snapshot = states;
    assert_eq!(acquire_all(&mut states, 5), None);
    assert_eq!(states, snapshot);
}

#[test]
fn event_manual_and_auto_set_reset_pulse_conformance() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, event(true, false)).unwrap();
    dev.insert(2, event(false, false)).unwrap();
    dev.insert(3, sem(1, 1)).unwrap();

    // Manual-reset set wakes all queued wait-any and wait-all waiters and stays set.
    let m_any = dev.begin_wait(1, &[1], None, false).unwrap();
    let m_all = dev.begin_wait(2, &[1, 3], None, true).unwrap();
    let set = dev.event_set(1).unwrap();
    assert_eq!((set.value, set.woke), (false, true));
    assert_eq!(dev.end_wait(m_any), ok_at(0));
    assert_eq!(dev.end_wait(m_all), ok_at(0));
    assert_eq!(dev.event_read(1).unwrap().signaled, 1);
    assert!(dev.event_set(1).unwrap().value, "previous state was true");
    assert!(
        dev.event_pulse(1).unwrap().value,
        "pulse reports previous true"
    );
    assert_eq!(dev.event_read(1).unwrap().signaled, 0);

    // Auto-reset set wakes one FIFO waiter; second waits until another set.
    let a1 = dev.begin_wait(1, &[2], None, false).unwrap();
    let a2 = dev.begin_wait(2, &[2], None, false).unwrap();
    assert!(dev.event_set(2).unwrap().woke);
    assert_eq!(dev.end_wait(a1), ok_at(0));
    assert_eq!(dev.outcome(a2), None);
    assert_eq!(dev.event_read(2).unwrap().signaled, 0);
    assert!(dev.event_set(2).unwrap().woke);
    assert_eq!(dev.end_wait(a2), ok_at(0));

    // Auto-reset pulse prefers queued WAIT_ALL over WAIT_ANY.
    dev.sem_release(3, 1).unwrap();
    let p_any = dev.begin_wait(1, &[2], None, false).unwrap();
    let p_all = dev.begin_wait(2, &[2, 3], None, true).unwrap();
    let pulsed = dev.event_pulse(2).unwrap();
    assert_eq!((pulsed.value, pulsed.woke), (false, true));
    assert_eq!(dev.end_wait(p_all), ok_at(0));
    assert_eq!(dev.outcome(p_any), None);
    assert_eq!(dev.event_read(2).unwrap().signaled, 0);
    assert_eq!(dev.sem_read(3).unwrap().count, 0);
    dev.end_wait(p_any);

    // Manual-reset pulse wakes multiple WAIT_ALL and WAIT_ANY waiters and clears.
    dev.sem_release(3, 1).unwrap();
    let mp_all = dev.begin_wait(1, &[1, 3], None, true).unwrap();
    let mp_any1 = dev.begin_wait(2, &[1], None, false).unwrap();
    let mp_any2 = dev.begin_wait(3, &[1], None, false).unwrap();
    assert!(dev.event_pulse(1).unwrap().woke);
    assert_eq!(dev.end_wait(mp_all), ok_at(0));
    assert_eq!(dev.end_wait(mp_any1), ok_at(0));
    assert_eq!(dev.end_wait(mp_any2), ok_at(0));
    assert_eq!(dev.event_read(1).unwrap().signaled, 0);
}

#[test]
fn wait_any_max_count_duplicates_empty_and_alert_rules() {
    let mut dev = NtsyncDevice::new();
    let mut ids = [0u64; NTSYNC_MAX_WAIT_COUNT + 1];
    for (i, slot) in ids.iter_mut().enumerate() {
        let id = (i + 1) as u64;
        dev.insert(id, event(false, false)).unwrap();
        *slot = id;
    }
    let alert_id = 100;
    dev.insert(alert_id, event(false, false)).unwrap();

    // 65 objects rejected; 64 + alert accepted and alerted at index 64.
    assert_eq!(
        dev.begin_wait(1, &ids, None, false),
        Err(NtsyncError::InvalidArgument)
    );
    let w64 = dev
        .begin_wait(1, &ids[..NTSYNC_MAX_WAIT_COUNT], Some(alert_id), false)
        .unwrap();
    assert!(dev.event_set(alert_id).unwrap().woke);
    assert_eq!(dev.end_wait(w64), ok_at(NTSYNC_MAX_WAIT_COUNT as u32));

    // Duplicate object in WAIT_ANY acquires only once at lowest index.
    dev.insert(200, sem(2, 2)).unwrap();
    let dup = dev.begin_wait(1, &[200, 200], Some(200), false).unwrap();
    assert_eq!(dev.end_wait(dup), ok_at(0));
    assert_eq!(dev.sem_read(200).unwrap().count, 1);

    // Empty WAIT_ANY with alert wakes on alert at index 0; without alert stays pending.
    let ea = dev.begin_wait(1, &[], Some(alert_id), false).unwrap();
    assert_eq!(dev.outcome(ea), None);
    assert!(dev.event_set(alert_id).unwrap().woke);
    assert_eq!(dev.end_wait(ea), ok_at(0));
    let en = dev.begin_wait(1, &[], None, false).unwrap();
    assert_eq!(dev.end_wait(en), None);

    // Alert set after object already satisfied waiter does not get consumed.
    dev.insert(201, sem(1, 1)).unwrap();
    let w = dev.begin_wait(1, &[201], Some(alert_id), false).unwrap();
    assert_eq!(dev.outcome(w), ok_at(0));
    assert!(!dev.event_set(alert_id).unwrap().woke);
    assert_eq!(dev.event_read(alert_id).unwrap().signaled, 1);
    assert_eq!(dev.end_wait(w), ok_at(0));
}

#[test]
fn wait_all_max_count_contention_mutex_saturation_and_alert_safety() {
    let mut dev = NtsyncDevice::new();
    let mut ids = [0u64; NTSYNC_MAX_WAIT_COUNT + 1];
    for (i, slot) in ids.iter_mut().enumerate() {
        let id = (i + 1) as u64;
        dev.insert(id, event(true, true)).unwrap();
        *slot = id;
    }
    assert_eq!(
        dev.begin_wait(1, &ids, None, true),
        Err(NtsyncError::InvalidArgument)
    );
    let w64 = dev
        .begin_wait(1, &ids[..NTSYNC_MAX_WAIT_COUNT], None, true)
        .unwrap();
    assert_eq!(dev.end_wait(w64), ok_at(0));

    // Empty WAIT_ALL succeeds immediately even with unsignaled alert.
    dev.insert(100, event(false, false)).unwrap();
    let empty = dev.begin_wait(1, &[], Some(100), true).unwrap();
    assert_eq!(dev.end_wait(empty), ok_at(0));

    // Two queued WAIT_ALL waiters sharing an auto-reset event: only first wakes.
    dev.insert(101, event(false, false)).unwrap();
    dev.insert(102, sem(1, 1)).unwrap();
    dev.insert(103, sem(1, 1)).unwrap();
    let w1 = dev.begin_wait(1, &[101, 102], None, true).unwrap();
    let w2 = dev.begin_wait(2, &[101, 103], None, true).unwrap();
    assert!(dev.event_set(101).unwrap().woke);
    assert_eq!(dev.end_wait(w1), ok_at(0));
    assert_eq!(dev.outcome(w2), None);
    assert_eq!(dev.sem_read(102).unwrap().count, 0);
    assert_eq!(dev.sem_read(103).unwrap().count, 1, "untouched");
    dev.end_wait(w2);

    // Saturated mutex at u32::MAX prevents WAIT_ALL; alert wakes cleanly leaving all untouched.
    dev.insert(104, mutex(5, u32::MAX)).unwrap();
    dev.insert(105, mutex(6, 1)).unwrap();
    dev.mutex_kill(105, 6).unwrap();
    let sat = dev.begin_wait(5, &[104, 105], Some(100), true).unwrap();
    assert_eq!(dev.outcome(sat), None);
    assert!(dev.event_set(100).unwrap().woke);
    assert_eq!(dev.end_wait(sat), ok_at(2));
    assert!(dev.mutex_read(105).unwrap().1, "abandoned state untouched");
    assert_eq!(dev.mutex_read(104).unwrap().0.count, u32::MAX);
}

#[test]
fn closed_object_keeps_wait_all_alive_and_double_end_wait_is_safe() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(1, 1)).unwrap();
    dev.insert(2, event(false, false)).unwrap();
    let w = dev.begin_wait(4, &[1, 2], None, true).unwrap();

    // Closing object 1 while queued keeps it alive until end_wait.
    dev.close(1);
    assert!(dev.contains(1));
    assert_eq!(dev.insert(1, sem(0, 1)), Err(NtsyncError::InvalidArgument));
    assert!(dev.event_set(2).unwrap().woke);
    assert_eq!(dev.end_wait(w), ok_at(0));
    assert!(!dev.contains(1));
    assert_eq!(dev.end_wait(w), None);
    assert_eq!(dev.waiter_count(), 0);

    // Unknown ids always yield EINVAL.
    assert_eq!(dev.sem_read(999), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.mutex_read(999), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.event_read(999), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.sem_release(999, 1), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.mutex_unlock(999, 1), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.mutex_kill(999, 1), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.event_set(999), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.event_reset(999), Err(NtsyncError::InvalidArgument));
    assert_eq!(dev.event_pulse(999), Err(NtsyncError::InvalidArgument));
}
