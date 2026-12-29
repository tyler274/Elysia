// Wave M52.1 (DAB-3448): Formal invariants for L1 idle halt gating, POSIX
// pipe/stream poll POLLHUP/POLLERR + drain-before-EOF semantics, and monotonic
// exit/reap ordering (`notify` strictly before `unlink`, excluding `Finished`
// tasks pinned by outstanding wakers from live counts and `/proc`).
use vstd::prelude::*;

verus! {

pub const POLLIN_BIT: i16 = 0x0001;
pub const POLLOUT_BIT: i16 = 0x0004;
pub const POLLERR_BIT: i16 = 0x0008;
pub const POLLHUP_BIT: i16 = 0x0010;
pub const POLLRDNORM_BIT: i16 = 0x0040;
pub const POLLWRNORM_BIT: i16 = 0x0100;

#[derive(PartialEq, Eq)]
pub enum IdleAction {
    SleepUntilIrq,
    Reschedule,
    ReturnToUser,
}

pub open spec fn spec_decide_idle_step(is_idle: bool, has_pending_work: bool) -> IdleAction {
    if !is_idle {
        IdleAction::ReturnToUser
    } else if has_pending_work {
        IdleAction::Reschedule
    } else {
        IdleAction::SleepUntilIrq
    }
}

pub open spec fn spec_pipe_poll_revents(
    can_read: bool,
    can_write: bool,
    has_data: bool,
    has_space: bool,
    writer_gone: bool,
    reader_gone: bool,
    requested: i16,
) -> i16 {
    let r = if can_read && has_data { requested & (POLLIN_BIT | POLLRDNORM_BIT) } else { 0i16 };
    let w = if can_write && has_space { requested & (POLLOUT_BIT | POLLWRNORM_BIT) } else { 0i16 };
    let h = if can_read && writer_gone { POLLHUP_BIT } else { 0i16 };
    let e = if can_write && reader_gone { POLLERR_BIT } else { 0i16 };
    r | w | h | e
}

#[derive(PartialEq, Eq)]
pub enum ExitParentStep {
    NotifyChildState,
    UnlinkFromChildren,
}

pub open spec fn spec_next_exit_parent_step(notified: bool) -> ExitParentStep {
    if notified {
        ExitParentStep::UnlinkFromChildren
    } else {
        ExitParentStep::NotifyChildState
    }
}

pub open spec fn spec_is_live_peer_task(upgraded: bool, finished: bool) -> bool {
    upgraded && !finished
}

pub open spec fn spec_should_show_in_proc(upgraded: bool, finished: bool) -> bool {
    upgraded && !finished
}

pub proof fn lemma_idle_halts_iff_idle_and_empty(is_idle: bool, has_pending_work: bool)
    ensures
        (spec_decide_idle_step(is_idle, has_pending_work) == IdleAction::SleepUntilIrq)
            == (is_idle && !has_pending_work),
        (spec_decide_idle_step(is_idle, has_pending_work) == IdleAction::Reschedule)
            == (is_idle && has_pending_work),
        (spec_decide_idle_step(is_idle, has_pending_work) == IdleAction::ReturnToUser)
            == !is_idle,
{
}

pub proof fn lemma_pipe_poll_hup_and_drain(
    can_read: bool,
    can_write: bool,
    has_data: bool,
    has_space: bool,
    writer_gone: bool,
    reader_gone: bool,
    requested: i16,
)
    ensures
        ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & POLLHUP_BIT) != 0)
            == (can_read && writer_gone),
        ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & POLLERR_BIT) != 0)
            == (can_write && reader_gone),
        (can_read && has_data && (requested & POLLIN_BIT) != 0)
            ==> ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & POLLIN_BIT) != 0),
        (can_read && !has_data)
            ==> ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & (POLLIN_BIT | POLLRDNORM_BIT)) == 0),
{
    assert(
        ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & POLLHUP_BIT) != 0)
            == (can_read && writer_gone)
    ) by (bit_vector);
    assert(
        ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & POLLERR_BIT) != 0)
            == (can_write && reader_gone)
    ) by (bit_vector);
    assert(
        (can_read && has_data && (requested & POLLIN_BIT) != 0)
            ==> ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & POLLIN_BIT) != 0)
    ) by (bit_vector);
    assert(
        (can_read && !has_data)
            ==> ((spec_pipe_poll_revents(can_read, can_write, has_data, has_space, writer_gone, reader_gone, requested) & (POLLIN_BIT | POLLRDNORM_BIT)) == 0)
    ) by (bit_vector);
}

pub proof fn lemma_exit_notifies_before_unlink(notified: bool)
    ensures
        (spec_next_exit_parent_step(notified) == ExitParentStep::NotifyChildState) == !notified,
        (spec_next_exit_parent_step(notified) == ExitParentStep::UnlinkFromChildren) == notified,
{
}

pub proof fn lemma_finished_task_never_live_or_visible(upgraded: bool, finished: bool)
    ensures
        spec_is_live_peer_task(upgraded, finished) == (upgraded && !finished),
        spec_should_show_in_proc(upgraded, finished) == (upgraded && !finished),
        finished ==> !spec_is_live_peer_task(upgraded, finished),
        finished ==> !spec_should_show_in_proc(upgraded, finished),
{
}

} // verus!

fn main() {}
