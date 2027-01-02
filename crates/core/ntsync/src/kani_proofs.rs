//! Kani proofs over arbitrary valid object states.

use crate::NtsyncError;
use crate::object::{ObjState, acquire_all};

fn any_valid_sem() -> ObjState {
    let max: u32 = kani::any();
    let count: u32 = kani::any::<u32>().min(max);
    ObjState::Sem { count, max }
}

fn any_valid_mutex() -> ObjState {
    let locked: bool = kani::any();
    let (owner, count) = if locked {
        let o: u32 = kani::any();
        let c: u32 = kani::any();
        (if o == 0 { 1 } else { o }, if c == 0 { 1 } else { c })
    } else {
        (0, 0)
    };
    ObjState::Mutex {
        owner,
        count,
        ownerdead: kani::any(),
    }
}

fn any_state() -> ObjState {
    match kani::any::<u8>() % 3 {
        0 => any_valid_sem(),
        1 => any_valid_mutex(),
        _ => ObjState::Event {
            manual: kani::any(),
            signaled: kani::any(),
        },
    }
}

/// `WAIT_ALL` takes every object or none: on failure no state changes, and on
/// success every object was signaled for the owner beforehand and has been
/// acquired exactly as a single acquisition would.
#[kani::proof]
fn wait_all_acquires_all_or_nothing() {
    let owner: u32 = kani::any();
    if owner == 0 {
        return;
    }
    let before = [any_state(), any_state(), any_state()];
    let mut after = before;
    match acquire_all(&mut after, owner) {
        None => {
            assert!(after == before);
            assert!(before.iter().any(|s| !s.is_signaled(owner)));
        }
        Some(acq) => {
            let mut ownerdead = false;
            for i in 0..before.len() {
                assert!(before[i].is_signaled(owner));
                let mut single = before[i];
                let one = single.try_acquire(owner).unwrap();
                ownerdead |= one.ownerdead;
                assert!(after[i] == single);
                assert!(after[i].is_valid());
            }
            assert!(acq.ownerdead == ownerdead);
        }
    }
}

/// No mutex operation underflows or overflows its count, and every one
/// preserves `owner == 0 <=> count == 0`.
#[kani::proof]
fn mutex_count_never_underflows() {
    let mut m = any_valid_mutex();
    let ObjState::Mutex { owner, count, .. } = m else {
        unreachable!()
    };
    let who: u32 = kani::any();
    let before = m;
    match kani::any::<u8>() % 3 {
        0 => match m.mutex_unlock(who) {
            Ok(prev) => {
                assert!(prev == count && prev >= 1 && who == owner && who != 0);
                let ObjState::Mutex { count: c, .. } = m else {
                    unreachable!()
                };
                assert!(c == prev - 1);
            }
            Err(e) => {
                assert!(m == before);
                assert!(
                    e == if who == 0 {
                        NtsyncError::InvalidArgument
                    } else {
                        NtsyncError::NotOwner
                    }
                );
            }
        },
        1 => {
            if m.try_acquire(who).is_none() {
                assert!(m == before);
            }
        }
        _ => {
            if m.mutex_kill(who).is_err() {
                assert!(m == before);
            }
        }
    }
    assert!(m.is_valid());
}

/// After `MUTEX_KILL`, the next acquirer, through wait-any or wait-all, is
/// told the mutex was abandoned, and only that acquirer is.
#[kani::proof]
fn abandoned_mutex_reports_ownerdead_to_next_waiter() {
    let owner: u32 = kani::any();
    let count: u32 = kani::any();
    if owner == 0 || count == 0 {
        return;
    }
    let mut m = ObjState::Mutex {
        owner,
        count,
        ownerdead: false,
    };
    assert!(m.mutex_kill(owner).is_ok());
    assert!(m.mutex_read().unwrap().1);

    let next: u32 = kani::any();
    if next == 0 {
        return;
    }
    let first = if kani::any() {
        m.try_acquire(next).unwrap()
    } else {
        let mut all = [
            m,
            ObjState::Event {
                manual: true,
                signaled: true,
            },
        ];
        let acq = acquire_all(&mut all, next).unwrap();
        m = all[0];
        acq
    };
    assert!(first.ownerdead);
    assert!(!m.mutex_read().unwrap().1);
    assert!(!m.try_acquire(next).unwrap().ownerdead);
}

/// A semaphore never exceeds its maximum or goes below zero.
#[kani::proof]
fn semaphore_stays_in_range() {
    let mut s = any_valid_sem();
    let before = s;
    if kani::any() {
        if s.sem_release(kani::any()).is_err() {
            assert!(s == before);
        }
    } else {
        let _ = s.try_acquire(kani::any());
    }
    assert!(s.is_valid());
}

/// Object constructors reject invalid combinations and only produce states
/// satisfying `is_valid()` (zero `kani::assume`).
#[kani::proof]
fn create_validation_enforces_invariants() {
    let s_count: u32 = kani::any();
    let s_max: u32 = kani::any();
    match ObjState::new_sem(crate::uapi::NtsyncSemArgs {
        count: s_count,
        max: s_max,
    }) {
        Ok(s) => {
            assert!(s_count <= s_max);
            assert!(s.is_valid());
        }
        Err(e) => {
            assert!(s_count > s_max);
            assert!(e == NtsyncError::InvalidArgument);
        }
    }

    let m_owner: u32 = kani::any();
    let m_count: u32 = kani::any();
    match ObjState::new_mutex(crate::uapi::NtsyncMutexArgs {
        owner: m_owner,
        count: m_count,
    }) {
        Ok(m) => {
            assert!((m_owner == 0) == (m_count == 0));
            assert!(m.is_valid());
        }
        Err(e) => {
            assert!((m_owner == 0) != (m_count == 0));
            assert!(e == NtsyncError::InvalidArgument);
        }
    }

    let ev = ObjState::new_event(crate::uapi::NtsyncEventArgs {
        manual: kani::any(),
        signaled: kani::any(),
    });
    assert!(ev.is_valid());
}

/// Manual-reset events stay signaled on acquire; auto-reset events clear on
/// acquire; `event_store` always reports the exact previous signaled state.
#[kani::proof]
fn event_store_and_acquire_invariants() {
    let manual: bool = kani::any();
    let signaled: bool = kani::any();
    let mut ev = ObjState::Event { manual, signaled };
    let owner: u32 = kani::any();
    if kani::any() {
        let next: bool = kani::any();
        assert!(ev.event_store(next) == Ok(signaled));
        let args = ev.event_read().unwrap();
        assert!(args.manual == u32::from(manual));
        assert!(args.signaled == u32::from(next));
    } else {
        match ev.try_acquire(owner) {
            None => {
                assert!(!signaled);
            }
            Some(acq) => {
                assert!(signaled);
                assert!(!acq.ownerdead);
                let after = ev.event_read().unwrap().signaled != 0;
                assert!(after == manual);
            }
        }
    }
    assert!(ev.is_valid());
}

/// Failed `WAIT_ALL` involving an abandoned mutex leaves `ownerdead` set and
/// all objects untouched; succeeding `WAIT_ALL` reports and clears `ownerdead`.
#[kani::proof]
fn wait_all_abandoned_mutex_failure_preserves_ownerdead() {
    let owner: u32 = kani::any();
    let count: u32 = kani::any();
    let next: u32 = kani::any();
    let signaled: bool = kani::any();
    if owner != 0 && count != 0 && next != 0 {
        let mut m = ObjState::Mutex {
            owner,
            count,
            ownerdead: false,
        };
        assert!(m.mutex_kill(owner).is_ok());
        let mut all = [
            m,
            ObjState::Event {
                manual: kani::any(),
                signaled,
            },
        ];
        let before = all;
        match acquire_all(&mut all, next) {
            None => {
                assert!(!signaled);
                assert!(all == before);
                assert!(all[0].mutex_read().unwrap().1);
            }
            Some(acq) => {
                assert!(signaled);
                assert!(acq.ownerdead);
                assert!(!all[0].mutex_read().unwrap().1);
                let (margs, dead) = all[0].mutex_read().unwrap();
                assert!(margs.owner == next && margs.count == 1 && !dead);
            }
        }
    }
}

/// Type-mismatched operations always return `InvalidArgument` without mutating
/// the object (zero `kani::assume`).
#[kani::proof]
fn wrong_type_ops_never_mutate_state() {
    let mut s = ObjState::Sem {
        count: 0,
        max: kani::any(),
    };
    let s_before = s;
    assert!(s.mutex_unlock(kani::any()) == Err(NtsyncError::InvalidArgument));
    assert!(s.mutex_kill(kani::any()) == Err(NtsyncError::InvalidArgument));
    assert!(s.mutex_read() == Err(NtsyncError::InvalidArgument));
    assert!(s.event_store(kani::any()) == Err(NtsyncError::InvalidArgument));
    assert!(s.event_read() == Err(NtsyncError::InvalidArgument));
    assert!(s == s_before);

    let mut ev = ObjState::Event {
        manual: kani::any(),
        signaled: kani::any(),
    };
    let ev_before = ev;
    assert!(ev.sem_release(kani::any()) == Err(NtsyncError::InvalidArgument));
    assert!(ev.sem_read() == Err(NtsyncError::InvalidArgument));
    assert!(ev.mutex_unlock(kani::any()) == Err(NtsyncError::InvalidArgument));
    assert!(ev.mutex_kill(kani::any()) == Err(NtsyncError::InvalidArgument));
    assert!(ev.mutex_read() == Err(NtsyncError::InvalidArgument));
    assert!(ev == ev_before);
}

/// Semaphore release never partially mutates `count` on overflow and strictly
/// preserves `count <= max` across all valid inputs (zero `kani::assume`).
#[kani::proof]
fn sem_release_overflow_is_atomic() {
    let count: u32 = kani::any();
    let max: u32 = kani::any();
    let add: u32 = kani::any();
    if let Ok(mut sem) = ObjState::new_sem(crate::uapi::NtsyncSemArgs { count, max }) {
        let before = sem;
        match sem.sem_release(add) {
            Ok(prev) => {
                assert!(prev == count);
                let after = sem.sem_read().unwrap();
                assert!(after.max == max);
                assert!(after.count <= max);
                assert!(count.checked_add(add) == Some(after.count));
            }
            Err(err) => {
                assert!(err == NtsyncError::Overflow);
                assert!(sem == before);
                assert!(count.checked_add(add).is_none_or(|sum| sum > max));
            }
        }
    }
}

/// Modeling `event_pulse` (`set(true)` then `set(false)`): always reports the
/// previous signaled state and always finishes unsignaled (zero `kani::assume`).
#[kani::proof]
fn event_pulse_sequence_always_ends_unsignaled() {
    let manual: bool = kani::any();
    let signaled: bool = kani::any();
    let mut ev = ObjState::Event { manual, signaled };
    let prev = ev.event_store(true).unwrap();
    assert!(prev == signaled);
    assert!(ev.event_read().unwrap().signaled == 1);
    let mid = ev.event_store(false).unwrap();
    assert!(mid);
    let final_args = ev.event_read().unwrap();
    assert!(final_args.signaled == 0);
    assert!(final_args.manual == u32::from(manual));
}
