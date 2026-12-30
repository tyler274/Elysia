//! Unbounded Verus state-machine proofs for lock-release-before-waker-drop/wake
//! invariants in `crates/core/sync` and `crates/core/memory/src/kbuf.rs`.
//!
//! Models the exact transition rule preventing re-entrant `SpinLockIrq`
//! self-deadlocks when dropping the last task `Arc` inside `Waker::wake()` or
//! `Waker::drop()` drops a suspended future referencing the same primitive.

use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CancelActionKind {
    None,
    Drop,
    Wake,
}

pub struct LockWakeState {
    pub spin_held: bool,
    pub is_locked: bool,
    pub waiters_len: nat,
    pub pending_drop: nat,
    pub pending_wake: nat,
}

impl LockWakeState {
    pub open spec fn inv(self) -> bool {
        self.spin_held ==> (self.pending_drop == 0 && self.pending_wake == 0)
    }

    pub open spec fn init() -> Self {
        LockWakeState {
            spin_held: false,
            is_locked: false,
            waiters_len: 0,
            pending_drop: 0,
            pending_wake: 0,
        }
    }
}

pub open spec fn step_acquire_spin(s: LockWakeState) -> LockWakeState {
    LockWakeState { spin_held: true, ..s }
}

pub open spec fn step_unlock_extract(s: LockWakeState) -> (LockWakeState, bool) {
    if s.waiters_len > 0 {
        (
            LockWakeState {
                is_locked: false,
                waiters_len: (s.waiters_len - 1) as nat,
                ..s
            },
            true,
        )
    } else {
        (LockWakeState { is_locked: false, ..s }, false)
    }
}

pub open spec fn step_cancel_extract(
    s: LockWakeState,
    found: bool,
) -> (LockWakeState, CancelActionKind) {
    if found && s.waiters_len > 0 {
        (
            LockWakeState {
                waiters_len: (s.waiters_len - 1) as nat,
                ..s
            },
            CancelActionKind::Drop,
        )
    } else if !found && !s.is_locked && s.waiters_len > 0 {
        (
            LockWakeState {
                waiters_len: (s.waiters_len - 1) as nat,
                ..s
            },
            CancelActionKind::Wake,
        )
    } else {
        (s, CancelActionKind::None)
    }
}

pub open spec fn step_release_spin_then_finish(
    s: LockWakeState,
    action: CancelActionKind,
) -> LockWakeState {
    match action {
        CancelActionKind::None => LockWakeState { spin_held: false, ..s },
        CancelActionKind::Drop => LockWakeState {
            spin_held: false,
            pending_drop: s.pending_drop + 1,
            ..s
        },
        CancelActionKind::Wake => LockWakeState {
            spin_held: false,
            pending_wake: s.pending_wake + 1,
            ..s
        },
    }
}

pub open spec fn step_complete_pending(s: LockWakeState) -> LockWakeState {
    LockWakeState {
        pending_drop: 0,
        pending_wake: 0,
        ..s
    }
}

pub proof fn lemma_init_preserves_inv()
    ensures
        LockWakeState::init().inv(),
{
}

pub proof fn lemma_unlock_releases_before_wake(s: LockWakeState)
    requires
        !s.spin_held,
        s.pending_drop == 0,
        s.pending_wake == 0,
    ensures
        ({
            let s1 = step_acquire_spin(s);
            let (s2, has_waker) = step_unlock_extract(s1);
            let action = if has_waker { CancelActionKind::Wake } else { CancelActionKind::None };
            let s3 = step_release_spin_then_finish(s2, action);
            let s4 = step_complete_pending(s3);
            s1.inv()
                && s2.inv()
                && !s2.is_locked
                && s3.inv()
                && !s3.spin_held
                && (s.waiters_len > 0 ==> s3.pending_wake == 1)
                && (s.waiters_len > 0 ==> s2.waiters_len == s.waiters_len - 1)
                && s4.inv()
                && s4.pending_drop == 0
                && s4.pending_wake == 0
        }),
{
}

pub proof fn lemma_cancel_releases_before_drop_or_wake(s: LockWakeState, found: bool)
    requires
        !s.spin_held,
        s.pending_drop == 0,
        s.pending_wake == 0,
    ensures
        ({
            let s1 = step_acquire_spin(s);
            let (s2, action) = step_cancel_extract(s1, found);
            let s3 = step_release_spin_then_finish(s2, action);
            let s4 = step_complete_pending(s3);
            s1.inv()
                && s2.inv()
                && s3.inv()
                && !s3.spin_held
                && (found && s.waiters_len > 0 ==> action == CancelActionKind::Drop && s3.pending_drop == 1)
                && (!found && !s.is_locked && s.waiters_len > 0 ==> action == CancelActionKind::Wake && s3.pending_wake == 1)
                && s4.inv()
                && s4.pending_drop == 0
                && s4.pending_wake == 0
        }),
{
}

pub proof fn lemma_reentrant_cancel_safe_after_release(s: LockWakeState, found: bool)
    requires
        !s.spin_held,
        s.pending_drop == 0,
        s.pending_wake == 0,
    ensures
        ({
            // After releasing spinlock on unlock, a re-entrant cancel triggered
            // by dropping the woken task's Arc always observes `!spin_held`.
            let s1 = step_acquire_spin(s);
            let (s2, has_waker) = step_unlock_extract(s1);
            let action = if has_waker { CancelActionKind::Wake } else { CancelActionKind::None };
            let s3 = step_release_spin_then_finish(s2, action);
            let s4 = step_complete_pending(s3);
            let s5 = step_acquire_spin(s4);
            let (s6, action2) = step_cancel_extract(s5, found);
            let s7 = step_release_spin_then_finish(s6, action2);
            !s3.spin_held && s4.inv() && s5.inv() && s6.inv() && s7.inv() && !s7.spin_held
        }),
{
}

pub proof fn lemma_waiter_count_never_underflows(s: LockWakeState, found: bool)
    requires
        !s.spin_held,
        s.pending_drop == 0,
        s.pending_wake == 0,
    ensures
        ({
            let s1 = step_acquire_spin(s);
            let (s2, _) = step_cancel_extract(s1, found);
            let (s3, _) = step_unlock_extract(s1);
            s2.waiters_len <= s.waiters_len && s3.waiters_len <= s.waiters_len
        }),
{
}

} // verus!

fn main() {}
