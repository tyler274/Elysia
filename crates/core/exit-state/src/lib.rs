//! Pure-safe process and thread-group exit transition decisions.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Action taken when a thread calls `exit_group(2)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupExitDecision {
    /// Transition the group to exiting and perform group teardown.
    BeginTeardown,
    /// Another thread already started teardown; only finish this thread.
    FinishThreadOnly,
}

/// Action taken when a single thread calls `exit(2)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadExitDecision {
    /// Last live thread: escalate to `exit_group` teardown.
    EscalateToGroupExit,
    /// Peer threads remain: detach and finish only this thread.
    FinishSingleThread,
}

/// Decides whether `exit_group` performs teardown or yields to an in-flight exit.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == if is_running {
            GroupExitDecision::BeginTeardown
        } else {
            GroupExitDecision::FinishThreadOnly
        }
))]
#[must_use]
pub const fn decide_group_exit(is_running: bool) -> GroupExitDecision {
    if is_running {
        GroupExitDecision::BeginTeardown
    } else {
        GroupExitDecision::FinishThreadOnly
    }
}

/// Decides whether a departing thread must escalate to `do_exit_group`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == if live_tasks <= 1 {
            ThreadExitDecision::EscalateToGroupExit
        } else {
            ThreadExitDecision::FinishSingleThread
        }
))]
#[must_use]
pub const fn decide_thread_exit(live_tasks: usize) -> ThreadExitDecision {
    if live_tasks <= 1 {
        ThreadExitDecision::EscalateToGroupExit
    } else {
        ThreadExitDecision::FinishSingleThread
    }
}

/// Monotonic process lifecycle state governing group exit and zombie reaping.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProcessLifecycleState {
    /// Process is executing normally.
    Running = 0,
    /// `exit_group` teardown has begun.
    GroupExiting = 1,
    /// All threads exited; awaiting parent `wait4`/`waitid` reap.
    Zombie = 2,
    /// Absorbing terminal state after parent reap (cannot re-enter or double-reap).
    Reaped = 3,
}

/// Returns `true` iff transitioning `from -> to` preserves monotonic lifecycle order.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[must_use]
pub const fn can_transition_lifecycle(
    from: ProcessLifecycleState,
    to: ProcessLifecycleState,
) -> bool {
    matches!(
        (from, to),
        (
            ProcessLifecycleState::Running,
            ProcessLifecycleState::GroupExiting
        ) | (
            ProcessLifecycleState::GroupExiting,
            ProcessLifecycleState::Zombie
        ) | (ProcessLifecycleState::Zombie, ProcessLifecycleState::Reaped)
    )
}

/// Returns `true` iff a process in `state` may be reaped (transitioned to `Reaped`)
/// under the given `WNOWAIT` flag.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[must_use]
pub const fn can_reap_zombie(state: ProcessLifecycleState, nowait: bool) -> bool {
    !nowait && matches!(state, ProcessLifecycleState::Zombie)
}

/// Returns `true` iff a `Weak<Work>` entry in `process.tasks` represents a live
/// peer thread (must exclude `Finished` threads still retained by a `Waker`).
#[must_use]
pub const fn is_live_peer_task(upgraded: bool, finished: bool) -> bool {
    upgraded && !finished
}

/// Returns `true` iff a `Weak<Work>` entry in `TASK_LIST` should be exposed in
/// `/proc` (hides already-finished tasks still pinned by an outstanding `Waker`).
#[must_use]
pub const fn should_show_in_proc(upgraded: bool, finished: bool) -> bool {
    upgraded && !finished
}

/// Ordered parent teardown steps required during `do_exit_group` so `wait4(2)`
/// never observes `children.is_empty()` before the child exit event is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitParentStep {
    /// Publish exit status to `parent.child_notifiers` first.
    NotifyChildState,
    /// Remove the exiting TGID from `parent.children` second.
    UnlinkFromChildren,
}

/// Returns the required next parent teardown step given whether the exit status
/// has already been published to `parent.child_notifiers`.
#[must_use]
pub const fn next_exit_parent_step(notified: bool) -> ExitParentStep {
    if notified {
        ExitParentStep::UnlinkFromChildren
    } else {
        ExitParentStep::NotifyChildState
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_exit_starts_teardown_only_when_running() {
        assert_eq!(decide_group_exit(true), GroupExitDecision::BeginTeardown);
        assert_eq!(
            decide_group_exit(false),
            GroupExitDecision::FinishThreadOnly
        );
    }

    #[test]
    fn thread_exit_escalates_for_zero_or_one_live_task() {
        assert_eq!(
            decide_thread_exit(0),
            ThreadExitDecision::EscalateToGroupExit
        );
        assert_eq!(
            decide_thread_exit(1),
            ThreadExitDecision::EscalateToGroupExit
        );
        assert_eq!(
            decide_thread_exit(2),
            ThreadExitDecision::FinishSingleThread
        );
        assert_eq!(
            decide_thread_exit(usize::MAX),
            ThreadExitDecision::FinishSingleThread
        );
    }

    #[test]
    fn exit_decisions_are_total() {
        let g = decide_group_exit(true);
        assert_ne!(g, decide_group_exit(false));
    }

    #[test]
    fn thread_exit_boundary_at_two() {
        assert_ne!(decide_thread_exit(1), decide_thread_exit(2));
    }

    #[test]
    fn lifecycle_fsm_is_monotonic_and_prevents_double_reap() {
        assert!(can_transition_lifecycle(
            ProcessLifecycleState::Running,
            ProcessLifecycleState::GroupExiting
        ));
        assert!(can_transition_lifecycle(
            ProcessLifecycleState::GroupExiting,
            ProcessLifecycleState::Zombie
        ));
        assert!(can_transition_lifecycle(
            ProcessLifecycleState::Zombie,
            ProcessLifecycleState::Reaped
        ));
        assert!(!can_transition_lifecycle(
            ProcessLifecycleState::Reaped,
            ProcessLifecycleState::Reaped
        ));
        assert!(!can_transition_lifecycle(
            ProcessLifecycleState::Zombie,
            ProcessLifecycleState::Running
        ));
        assert!(can_reap_zombie(ProcessLifecycleState::Zombie, false));
        assert!(!can_reap_zombie(ProcessLifecycleState::Zombie, true));
        assert!(!can_reap_zombie(ProcessLifecycleState::Reaped, false));
    }

    #[test]
    fn live_peer_and_exit_parent_ordering() {
        assert!(is_live_peer_task(true, false));
        assert!(!is_live_peer_task(true, true));
        assert!(!is_live_peer_task(false, false));
        assert!(should_show_in_proc(true, false));
        assert!(!should_show_in_proc(true, true));
        assert_eq!(
            next_exit_parent_step(false),
            ExitParentStep::NotifyChildState
        );
        assert_eq!(
            next_exit_parent_step(true),
            ExitParentStep::UnlinkFromChildren
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_exit_decisions_exact() {
        let running: bool = kani::any();
        assert_eq!(
            decide_group_exit(running) == GroupExitDecision::BeginTeardown,
            running
        );
        let live: usize = kani::any();
        assert_eq!(
            decide_thread_exit(live) == ThreadExitDecision::EscalateToGroupExit,
            live <= 1
        );
    }

    #[kani::proof]
    fn kani_lifecycle_reap_strict_and_absorbing() {
        let decode = |v: u8| match v & 3 {
            0 => ProcessLifecycleState::Running,
            1 => ProcessLifecycleState::GroupExiting,
            2 => ProcessLifecycleState::Zombie,
            _ => ProcessLifecycleState::Reaped,
        };
        let from = decode(kani::any());
        let to = decode(kani::any());
        let nowait: bool = kani::any();
        if can_transition_lifecycle(from, to) {
            assert!((to as u8) == (from as u8) + 1);
        }
        assert!(!can_transition_lifecycle(ProcessLifecycleState::Reaped, to));
        if can_reap_zombie(from, nowait) {
            assert!(from == ProcessLifecycleState::Zombie && !nowait);
        }
    }

    #[kani::proof]
    fn kani_live_peer_and_parent_order() {
        let upgraded: bool = kani::any();
        let finished: bool = kani::any();
        let notified: bool = kani::any();
        assert_eq!(is_live_peer_task(upgraded, finished), upgraded && !finished);
        assert_eq!(
            should_show_in_proc(upgraded, finished),
            upgraded && !finished
        );
        assert_eq!(
            next_exit_parent_step(notified) == ExitParentStep::NotifyChildState,
            !notified
        );
    }
}
