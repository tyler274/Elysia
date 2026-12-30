use vstd::prelude::*;

verus! {

pub const MSG_PEEK: u32 = 0x2;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_NOSIGNAL: u32 = 0x4000;
pub const SEND_FLAGS_MASK: u32 = 0xc8c5;
pub const RECV_FLAGS_MASK: u32 = 0x62;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EpollAddAction {
    Insert,
    ReplaceStale,
    RejectExists,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnixPipeSendOutcome {
    WriteOk,
    BrokenPipe,
    TryAgain,
}

pub const fn classify_epoll_add(occupied: bool, same_file: bool) -> (act: EpollAddAction)
    ensures
        !occupied ==> act == EpollAddAction::Insert,
        occupied && same_file ==> act == EpollAddAction::RejectExists,
        occupied && !same_file ==> act == EpollAddAction::ReplaceStale,
{
    if !occupied {
        EpollAddAction::Insert
    } else if same_file {
        EpollAddAction::RejectExists
    } else {
        EpollAddAction::ReplaceStale
    }
}

pub const fn decode_send_flags_bits(raw: u32) -> (out: (u32, bool))
    ensures
        out.0 == (raw & SEND_FLAGS_MASK),
        out.1 == ((raw & !SEND_FLAGS_MASK) != 0),
        ((raw & MSG_DONTWAIT) != 0) ==> ((out.0 & MSG_DONTWAIT) != 0),
        ((raw & MSG_NOSIGNAL) != 0) ==> ((out.0 & MSG_NOSIGNAL) != 0),
{
    let known = raw & SEND_FLAGS_MASK;
    let unknown = (raw & !SEND_FLAGS_MASK) != 0;
    proof {
        assert(((raw & 0x40u32) != 0u32) ==> (((raw & 0xc8c5u32) & 0x40u32) != 0u32)) by (bit_vector);
        assert(((raw & 0x4000u32) != 0u32) ==> (((raw & 0xc8c5u32) & 0x4000u32) != 0u32)) by (bit_vector);
    }
    (known, unknown)
}

pub const fn decode_recv_flags_bits(raw: u32) -> (out: (u32, bool))
    ensures
        out.0 == (raw & RECV_FLAGS_MASK),
        out.1 == ((raw & !RECV_FLAGS_MASK) != 0),
        ((raw & MSG_DONTWAIT) != 0) ==> ((out.0 & MSG_DONTWAIT) != 0),
        ((raw & MSG_PEEK) != 0) ==> ((out.0 & MSG_PEEK) != 0),
        ((raw & MSG_TRUNC) != 0) ==> ((out.0 & MSG_TRUNC) != 0),
{
    let known = raw & RECV_FLAGS_MASK;
    let unknown = (raw & !RECV_FLAGS_MASK) != 0;
    proof {
        assert(((raw & 0x40u32) != 0u32) ==> (((raw & 0x62u32) & 0x40u32) != 0u32)) by (bit_vector);
        assert(((raw & 0x2u32) != 0u32) ==> (((raw & 0x62u32) & 0x2u32) != 0u32)) by (bit_vector);
        assert(((raw & 0x20u32) != 0u32) ==> (((raw & 0x62u32) & 0x20u32) != 0u32)) by (bit_vector);
    }
    (known, unknown)
}

pub const fn classify_unix_pipe_send(
    peer_read_closed: bool,
    nonblock: bool,
    written: usize,
) -> (out: UnixPipeSendOutcome)
    ensures
        peer_read_closed ==> out == UnixPipeSendOutcome::BrokenPipe,
        (!peer_read_closed && nonblock && written == 0) ==> out == UnixPipeSendOutcome::TryAgain,
        (!peer_read_closed && (!nonblock || written > 0)) ==> out == UnixPipeSendOutcome::WriteOk,
{
    if peer_read_closed {
        UnixPipeSendOutcome::BrokenPipe
    } else if nonblock && written == 0 {
        UnixPipeSendOutcome::TryAgain
    } else {
        UnixPipeSendOutcome::WriteOk
    }
}

pub const fn shutdown_peer_close_flags(how: u8) -> (flags: (bool, bool))
    ensures
        how == 0 ==> flags.0 && !flags.1,
        how == 1 ==> !flags.0 && flags.1,
        how >= 2 ==> flags.0 && flags.1,
{
    if how == 0 {
        (true, false)
    } else if how == 1 {
        (false, true)
    } else {
        (true, true)
    }
}

fn main() {}

} // verus!
