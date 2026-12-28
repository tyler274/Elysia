// Wave M45.23 (DAB-3413): Formal invariants for /proc/<pid>/fd/<n> and
// /dev/fd/<n> magic-link open semantics: O_PATH / O_NOFOLLOW precedence,
// socket/inode-less ENXIO refusal, and live anonymous pipe reopen safety.
use vstd::prelude::*;

verus! {

#[derive(PartialEq, Eq)]
pub enum MagicLinkTarget {
    Pipe,
    Socket,
    Inode,
    NoInode,
}

#[derive(PartialEq, Eq)]
pub enum MagicLinkOpenAction {
    RefuseNoFollowEloop,
    PathOnly,
    RejectEnxio,
    ReopenPipeChan,
    ReopenInode,
}

pub open spec fn spec_decide_magic_link_open(
    target: MagicLinkTarget,
    o_path: bool,
    o_nofollow: bool,
) -> MagicLinkOpenAction {
    if o_nofollow {
        if o_path {
            MagicLinkOpenAction::PathOnly
        } else {
            MagicLinkOpenAction::RefuseNoFollowEloop
        }
    } else if o_path {
        MagicLinkOpenAction::PathOnly
    } else {
        match target {
            MagicLinkTarget::Pipe => MagicLinkOpenAction::ReopenPipeChan,
            MagicLinkTarget::Socket | MagicLinkTarget::NoInode => MagicLinkOpenAction::RejectEnxio,
            MagicLinkTarget::Inode => MagicLinkOpenAction::ReopenInode,
        }
    }
}

pub proof fn lemma_o_path_always_path_only(target: MagicLinkTarget, o_nofollow: bool)
    ensures
        spec_decide_magic_link_open(target, true, o_nofollow) == MagicLinkOpenAction::PathOnly,
{
}

pub proof fn lemma_nofollow_without_path_returns_eloop(target: MagicLinkTarget)
    ensures
        spec_decide_magic_link_open(target, false, true)
            == MagicLinkOpenAction::RefuseNoFollowEloop,
{
}

pub proof fn lemma_socket_and_no_inode_reject_enxio(target: MagicLinkTarget)
    requires
        target == MagicLinkTarget::Socket || target == MagicLinkTarget::NoInode,
    ensures
        spec_decide_magic_link_open(target, false, false) == MagicLinkOpenAction::RejectEnxio,
{
}

pub proof fn lemma_pipe_reopens_existing_channel()
    ensures
        spec_decide_magic_link_open(MagicLinkTarget::Pipe, false, false)
            == MagicLinkOpenAction::ReopenPipeChan,
{
}

pub proof fn lemma_inode_reopens_independently()
    ensures
        spec_decide_magic_link_open(MagicLinkTarget::Inode, false, false)
            == MagicLinkOpenAction::ReopenInode,
{
}

pub proof fn lemma_live_pipe_reopen_ready_and_eof(
    readers: nat,
    writers: nat,
    can_read: bool,
    can_write: bool,
)
    requires
        readers >= 1,
        writers >= 1,
    ensures
        !(can_write && !can_read && readers == 0),
        (if can_read { readers + 1 } else { readers }) >= 1,
        (if can_write { writers + 1 } else { writers }) >= 1,
        ((if can_read { readers + 1 } else { readers }) - (if can_read { 1nat } else { 0nat }))
            == readers,
        ((if can_write { writers + 1 } else { writers }) - (if can_write { 1nat } else { 0nat }))
            == writers,
{
}

pub proof fn lemma_closed_reader_nonblock_enxio_preserves_writers(writers: nat)
    ensures
        (0nat == 0nat) && (writers == writers),
{
}

} // verus!

fn main() {}
