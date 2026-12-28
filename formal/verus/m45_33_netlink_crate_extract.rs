use vstd::prelude::*;

verus! {

pub const AF_NETLINK: u16 = 16;
pub const NL_ADDR_LEN: usize = 12;
pub const DEFAULT_NL_RX_CAP: usize = 64;
pub const NL_EPERM: i32 = -1;
pub const NL_ENOENT: i32 = -2;
pub const NL_EIO: i32 = -5;
pub const NL_EBUSY: i32 = -16;
pub const NL_EEXIST: i32 = -17;
pub const NL_EINVAL: i32 = -22;
pub const NL_ENOSPC: i32 = -28;
pub const NL_EOPNOTSUPP: i32 = -95;
pub const NLMSG_ERROR_LEN: usize = 36;

pub open spec fn spec_can_enqueue(cur_len: usize, cap: usize) -> bool {
    cur_len < cap
}

pub fn check_enqueue(cur_len: usize, cap: usize) -> (ok: bool)
    ensures
        ok == spec_can_enqueue(cur_len, cap),
        ok ==> cur_len + 1 <= cap,
{
    cur_len < cap
}

pub open spec fn spec_errno_valid(e: i32) -> bool {
    e < 0
}

pub fn check_errno(kind: u8) -> (errno: i32)
    ensures
        spec_errno_valid(errno),
{
    match kind {
        0 => NL_EINVAL,
        1 => NL_EPERM,
        2 => NL_ENOSPC,
        3 => NL_ENOENT,
        4 => NL_EEXIST,
        5 => NL_EBUSY,
        6 => NL_EOPNOTSUPP,
        _ => NL_EIO,
    }
}

pub fn check_nl_addr_family(family: u16) -> (ok: bool)
    ensures
        ok == (family == AF_NETLINK),
{
    family == AF_NETLINK
}

pub fn check_recv_result_len(msg_len: usize, buf_len: usize, trunc: bool) -> (ret: usize)
    ensures
        trunc ==> ret == msg_len,
        !trunc ==> (ret <= msg_len && ret <= buf_len && (ret == msg_len || ret == buf_len)),
{
    if trunc || msg_len < buf_len {
        msg_len
    } else {
        buf_len
    }
}

pub fn smoke_checks() {
    assert(AF_NETLINK == 16u16);
    assert(NL_ADDR_LEN == 12usize);
    assert(DEFAULT_NL_RX_CAP == 64usize);
    assert(NL_EOPNOTSUPP == -95i32);
    assert(NLMSG_ERROR_LEN == 16usize + 4usize + 16usize);
    assert(spec_can_enqueue(0usize, DEFAULT_NL_RX_CAP));
    assert(!spec_can_enqueue(DEFAULT_NL_RX_CAP, DEFAULT_NL_RX_CAP));
}

} // verus!

fn main() {}
