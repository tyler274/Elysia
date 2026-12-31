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

/// Primary Linux `reboot(2)` magic (`LINUX_REBOOT_MAGIC1`).
pub const LINUX_REBOOT_MAGIC1: u32 = 0xfee1_dead;
/// Linux `reboot(2)` secondary magic (`LINUX_REBOOT_MAGIC2`).
pub const LINUX_REBOOT_MAGIC2: u32 = 672_274_793;
/// Linux `reboot(2)` secondary magic (`LINUX_REBOOT_MAGIC2A`).
pub const LINUX_REBOOT_MAGIC2A: u32 = 852_072_454;
/// Linux `reboot(2)` secondary magic (`LINUX_REBOOT_MAGIC2B`).
pub const LINUX_REBOOT_MAGIC2B: u32 = 369_367_448;
/// Linux `reboot(2)` secondary magic (`LINUX_REBOOT_MAGIC2C`).
pub const LINUX_REBOOT_MAGIC2C: u32 = 537_993_216;
/// Disable Ctrl-Alt-Del reboot (`LINUX_REBOOT_CMD_CAD_OFF`).
pub const LINUX_REBOOT_CMD_CAD_OFF: u32 = 0x0000_0000;
/// Enable Ctrl-Alt-Del reboot (`LINUX_REBOOT_CMD_CAD_ON`).
pub const LINUX_REBOOT_CMD_CAD_ON: u32 = 0x89ab_cdef;
/// Halt the system (`LINUX_REBOOT_CMD_HALT`).
pub const LINUX_REBOOT_CMD_HALT: u32 = 0xcdef_0123;
/// Power off the system (`LINUX_REBOOT_CMD_POWER_OFF`).
pub const LINUX_REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;
/// Restart the system (`LINUX_REBOOT_CMD_RESTART`).
pub const LINUX_REBOOT_CMD_RESTART: u32 = 0x0123_4567;
/// Restart with an optional boot command string (`LINUX_REBOOT_CMD_RESTART2`).
pub const LINUX_REBOOT_CMD_RESTART2: u32 = 0xa1b2_c3d4;

/// Decoded action for Linux `reboot(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootAction {
    /// Sync (bounded) and power off.
    PowerOff,
    /// Sync (bounded) and halt.
    Halt,
    /// Sync (bounded) and restart.
    Restart,
    /// Sync (bounded) and restart with optional argument.
    Restart2,
    /// Enable Ctrl-Alt-Del handling.
    CadOn,
    /// Disable Ctrl-Alt-Del handling.
    CadOff,
}

/// Validates `reboot(2)` magic values and decodes the requested command.
#[must_use]
pub const fn decode_reboot_cmd(magic: u32, magic2: u32, op: u32) -> Option<RebootAction> {
    if magic != LINUX_REBOOT_MAGIC1
        || (magic2 != LINUX_REBOOT_MAGIC2
            && magic2 != LINUX_REBOOT_MAGIC2A
            && magic2 != LINUX_REBOOT_MAGIC2B
            && magic2 != LINUX_REBOOT_MAGIC2C)
    {
        return None;
    }
    match op {
        LINUX_REBOOT_CMD_POWER_OFF => Some(RebootAction::PowerOff),
        LINUX_REBOOT_CMD_HALT => Some(RebootAction::Halt),
        LINUX_REBOOT_CMD_RESTART => Some(RebootAction::Restart),
        LINUX_REBOOT_CMD_RESTART2 => Some(RebootAction::Restart2),
        LINUX_REBOOT_CMD_CAD_ON => Some(RebootAction::CadOn),
        LINUX_REBOOT_CMD_CAD_OFF => Some(RebootAction::CadOff),
        _ => None,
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

    #[test]
    fn reboot_cmd_decodes_halt_restart2_and_rejects_bad_magic() {
        for m2 in [
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_MAGIC2A,
            LINUX_REBOOT_MAGIC2B,
            LINUX_REBOOT_MAGIC2C,
        ] {
            assert_eq!(
                decode_reboot_cmd(LINUX_REBOOT_MAGIC1, m2, LINUX_REBOOT_CMD_POWER_OFF),
                Some(RebootAction::PowerOff)
            );
            assert_eq!(
                decode_reboot_cmd(LINUX_REBOOT_MAGIC1, m2, LINUX_REBOOT_CMD_HALT),
                Some(RebootAction::Halt)
            );
            assert_eq!(
                decode_reboot_cmd(LINUX_REBOOT_MAGIC1, m2, LINUX_REBOOT_CMD_RESTART),
                Some(RebootAction::Restart)
            );
            assert_eq!(
                decode_reboot_cmd(LINUX_REBOOT_MAGIC1, m2, LINUX_REBOOT_CMD_RESTART2),
                Some(RebootAction::Restart2)
            );
            assert_eq!(
                decode_reboot_cmd(LINUX_REBOOT_MAGIC1, m2, LINUX_REBOOT_CMD_CAD_ON),
                Some(RebootAction::CadOn)
            );
            assert_eq!(
                decode_reboot_cmd(LINUX_REBOOT_MAGIC1, m2, LINUX_REBOOT_CMD_CAD_OFF),
                Some(RebootAction::CadOff)
            );
        }
        assert_eq!(
            decode_reboot_cmd(0, LINUX_REBOOT_MAGIC2, LINUX_REBOOT_CMD_RESTART2),
            None
        );
        assert_eq!(
            decode_reboot_cmd(LINUX_REBOOT_MAGIC1, 0, LINUX_REBOOT_CMD_HALT),
            None
        );
        assert_eq!(
            decode_reboot_cmd(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, 0xdead_beef),
            None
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

    #[kani::proof]
    fn kani_decode_reboot_cmd_sound() {
        let m1: u32 = kani::any();
        let m2: u32 = kani::any();
        let op: u32 = kani::any();
        if let Some(action) = decode_reboot_cmd(m1, m2, op) {
            assert_eq!(m1, LINUX_REBOOT_MAGIC1);
            assert!(
                m2 == LINUX_REBOOT_MAGIC2
                    || m2 == LINUX_REBOOT_MAGIC2A
                    || m2 == LINUX_REBOOT_MAGIC2B
                    || m2 == LINUX_REBOOT_MAGIC2C
            );
            let expected = match action {
                RebootAction::PowerOff => LINUX_REBOOT_CMD_POWER_OFF,
                RebootAction::Halt => LINUX_REBOOT_CMD_HALT,
                RebootAction::Restart => LINUX_REBOOT_CMD_RESTART,
                RebootAction::Restart2 => LINUX_REBOOT_CMD_RESTART2,
                RebootAction::CadOn => LINUX_REBOOT_CMD_CAD_ON,
                RebootAction::CadOff => LINUX_REBOOT_CMD_CAD_OFF,
            };
            assert_eq!(op, expected);
        }
    }
}
