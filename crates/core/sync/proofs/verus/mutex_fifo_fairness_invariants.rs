//! Unbounded Verus state-machine proofs for FIFO handoff fairness in
//! `crates/core/sync/src/mutex.rs`.
//!
//! Models `MutexState`'s `granted_to` handoff reservation ensuring:
//! 1. Mutual exclusion between `is_locked` and `granted_to`.
//! 2. Unlocking with queued waiters transfers ownership directly to the head
//!    waiter without exposing an unlocked barging window.
//! 3. Newly arriving or non-granted callers cannot steal a granted handoff.
//! 4. Cancelling the granted waiter passes the handoff directly to the next
//!    FIFO waiter (or clears the grant when the queue is empty).

use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FifoCancelAction {
    None,
    Drop,
    Wake,
}

pub struct MutexFifoState {
    pub is_locked: bool,
    pub has_grant: bool,
    pub granted_id: nat,
    pub waiters_len: nat,
    pub head_id: nat,
}

impl MutexFifoState {
    pub open spec fn inv(self) -> bool {
        (self.is_locked ==> !self.has_grant)
            && (self.has_grant ==> !self.is_locked)
            && (!self.is_locked && self.waiters_len > 0 ==> self.has_grant)
    }

    pub open spec fn init() -> Self {
        MutexFifoState {
            is_locked: false,
            has_grant: false,
            granted_id: 0,
            waiters_len: 0,
            head_id: 0,
        }
    }
}

pub open spec fn step_poll_lock(
    s: MutexFifoState,
    caller_has_id: bool,
    caller_id: nat,
    already_queued: bool,
) -> (MutexFifoState, bool) {
    let can_acquire = !s.is_locked
        && ((!s.has_grant && s.waiters_len == 0)
            || (s.has_grant && caller_has_id && caller_id == s.granted_id));
    if can_acquire {
        (
            MutexFifoState {
                is_locked: true,
                has_grant: false,
                granted_id: 0,
                waiters_len: if already_queued && s.waiters_len > 0 {
                    (s.waiters_len - 1) as nat
                } else {
                    s.waiters_len
                },
                head_id: s.head_id,
            },
            true,
        )
    } else {
        (
            MutexFifoState {
                waiters_len: if already_queued {
                    s.waiters_len
                } else {
                    s.waiters_len + 1
                },
                ..s
            },
            false,
        )
    }
}

pub open spec fn step_unlock(s: MutexFifoState) -> (MutexFifoState, bool) {
    if s.waiters_len > 0 {
        (
            MutexFifoState {
                is_locked: false,
                has_grant: true,
                granted_id: s.head_id,
                waiters_len: (s.waiters_len - 1) as nat,
                head_id: s.head_id + 1,
            },
            true,
        )
    } else {
        (
            MutexFifoState {
                is_locked: false,
                has_grant: false,
                granted_id: 0,
                waiters_len: 0,
                head_id: s.head_id,
            },
            false,
        )
    }
}

pub open spec fn step_cancel(
    s: MutexFifoState,
    is_granted: bool,
    found_in_queue: bool,
) -> (MutexFifoState, FifoCancelAction) {
    if s.has_grant && is_granted {
        if s.waiters_len > 0 {
            (
                MutexFifoState {
                    is_locked: false,
                    has_grant: true,
                    granted_id: s.head_id,
                    waiters_len: (s.waiters_len - 1) as nat,
                    head_id: s.head_id + 1,
                },
                FifoCancelAction::Wake,
            )
        } else {
            (
                MutexFifoState {
                    is_locked: false,
                    has_grant: false,
                    granted_id: 0,
                    waiters_len: 0,
                    head_id: s.head_id,
                },
                FifoCancelAction::None,
            )
        }
    } else if found_in_queue && s.waiters_len > 0 {
        (
            MutexFifoState {
                waiters_len: (s.waiters_len - 1) as nat,
                ..s
            },
            FifoCancelAction::Drop,
        )
    } else {
        (s, FifoCancelAction::None)
    }
}

pub proof fn lemma_init_preserves_inv()
    ensures
        MutexFifoState::init().inv(),
{
}

pub proof fn lemma_unlock_hands_off_without_barging_gap(s: MutexFifoState)
    requires
        s.inv(),
        s.is_locked,
    ensures
        ({
            let (s2, woke) = step_unlock(s);
            s2.inv()
                && !s2.is_locked
                && (s.waiters_len > 0 ==> woke && s2.has_grant && s2.granted_id == s.head_id && s2.waiters_len == s.waiters_len - 1)
                && (s.waiters_len == 0 ==> !woke && !s2.has_grant && s2.waiters_len == 0)
        }),
{
}

pub proof fn lemma_barger_cannot_steal_granted_handoff(
    s: MutexFifoState,
    caller_has_id: bool,
    caller_id: nat,
    already_queued: bool,
)
    requires
        s.inv(),
        s.has_grant,
        !caller_has_id || caller_id != s.granted_id,
    ensures
        ({
            let (s2, acquired) = step_poll_lock(s, caller_has_id, caller_id, already_queued);
            !acquired
                && s2.inv()
                && !s2.is_locked
                && s2.has_grant
                && s2.granted_id == s.granted_id
                && s2.waiters_len >= s.waiters_len
        }),
{
}

pub proof fn lemma_granted_waiter_acquires_immediately(s: MutexFifoState)
    requires
        s.inv(),
        s.has_grant,
    ensures
        ({
            let (s2, acquired) = step_poll_lock(s, true, s.granted_id, false);
            acquired
                && s2.inv()
                && s2.is_locked
                && !s2.has_grant
                && s2.waiters_len == s.waiters_len
        }),
{
}

pub proof fn lemma_cancel_granted_waiter_preserves_fifo(s: MutexFifoState)
    requires
        s.inv(),
        s.has_grant,
    ensures
        ({
            let (s2, action) = step_cancel(s, true, false);
            s2.inv()
                && !s2.is_locked
                && (s.waiters_len > 0 ==> action == FifoCancelAction::Wake && s2.has_grant && s2.granted_id == s.head_id && s2.waiters_len == s.waiters_len - 1)
                && (s.waiters_len == 0 ==> action == FifoCancelAction::None && !s2.has_grant && s2.waiters_len == 0)
        }),
{
}

pub proof fn lemma_cancel_queued_waiter_preserves_grant(s: MutexFifoState)
    requires
        s.inv(),
        s.has_grant,
        s.waiters_len > 0,
    ensures
        ({
            let (s2, action) = step_cancel(s, false, true);
            action == FifoCancelAction::Drop
                && s2.inv()
                && s2.has_grant
                && s2.granted_id == s.granted_id
                && s2.waiters_len == s.waiters_len - 1
        }),
{
}

} // verus!

fn main() {}
