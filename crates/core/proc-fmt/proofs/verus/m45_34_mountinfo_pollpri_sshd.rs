use vstd::prelude::*;

verus! {

pub const EPOLLPRI: u32 = 0x0002;
pub const EPOLLERR: u32 = 0x0008;
pub const EPOLLHUP: u32 = 0x0010;
pub const EPOLL_ALWAYS_MASK: u32 = EPOLLERR | EPOLLHUP;
pub const EPOLLONESHOT: u32 = 1u32 << 30;
pub const EPOLLET: u32 = 1u32 << 31;

pub const PROC_DEV_PTS_MAJOR: u32 = 136;
pub const PROC_DEV_RTC_MAJOR: u32 = 254;
pub const PROC_DEV_VIRTBLK_MAJOR: u32 = 253;

pub const MAX_EPOLL_NEST_DEPTH: usize = 4;

pub const IN_ALL_EVENTS: u32 = 0x0000_0fff;
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ISDIR: u32 = 0x4000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;
pub const INOTIFY_ALLOWED_MASK: u32 = IN_ALL_EVENTS
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ISDIR
    | IN_ONESHOT;

pub fn check_inotify_watch_mask(mask: u32) -> (ok: bool)
    ensures
        ok ==> (mask & !INOTIFY_ALLOWED_MASK) == 0,
        ok ==> (mask & IN_ALL_EVENTS) != 0,
        ok ==> !((mask & IN_MASK_ADD) != 0 && (mask & IN_MASK_CREATE) != 0),
{
    (mask & !INOTIFY_ALLOWED_MASK) == 0
        && (mask & IN_ALL_EVENTS) != 0
        && !((mask & IN_MASK_ADD) != 0 && (mask & IN_MASK_CREATE) != 0)
}

pub fn check_epoll_nest_depth(depth: usize) -> (can_descend: bool)
    ensures
        can_descend <==> depth < MAX_EPOLL_NEST_DEPTH,
{
    depth < MAX_EPOLL_NEST_DEPTH
}

pub open spec fn spec_next_mount_gen(cur: u64) -> u64 {
    if cur < u64::MAX { (cur + 1) as u64 } else { u64::MAX }
}

pub open spec fn spec_mount_gen_changed(cur: u64, seen: u64) -> bool {
    cur > seen
}

pub fn check_next_mount_gen(cur: u64) -> (next: u64)
    ensures
        next == spec_next_mount_gen(cur),
        next >= cur,
        cur < u64::MAX ==> next == cur + 1 && spec_mount_gen_changed(next, cur),
        cur == u64::MAX ==> next == u64::MAX,
{
    cur.saturating_add(1)
}

pub fn check_mount_gen_changed(cur: u64, seen: u64) -> (changed: bool)
    ensures
        changed == spec_mount_gen_changed(cur, seen),
        !changed ==> cur <= seen,
{
    cur > seen
}

pub fn check_poll_pri_claim(cur: u64, seen: u64) -> (claimed: Option<u64>)
    ensures
        claimed.is_some() <==> cur > seen,
        claimed.is_some() ==> claimed.unwrap() == cur,
        claimed.is_some() ==> !spec_mount_gen_changed(cur, claimed.unwrap()),
{
    if cur > seen {
        Some(cur)
    } else {
        None
    }
}

pub fn check_eval_pri_delivery(
    reg_events: u32,
    ready_bits: u32,
    edge_latched: u32,
    disarmed: bool,
) -> (res: (u32, u32, bool))
    ensures
        disarmed ==> res.0 == 0 && res.2,
        !disarmed && ready_bits == 0 ==> res.0 == 0 && res.1 == 0 && !res.2,
        (res.0 & !(ready_bits & (reg_events | EPOLL_ALWAYS_MASK))) == 0,
{
    if disarmed {
        assert((0u32 & !(ready_bits & (reg_events | EPOLL_ALWAYS_MASK))) == 0u32) by (bit_vector);
        return (0, edge_latched, true);
    }
    if ready_bits == 0 {
        assert((0u32 & !(ready_bits & (reg_events | EPOLL_ALWAYS_MASK))) == 0u32) by (bit_vector);
        return (0, 0, false);
    }
    let interesting = ready_bits & (reg_events | EPOLL_ALWAYS_MASK);
    if interesting == 0 {
        assert((0u32 & !(ready_bits & (reg_events | EPOLL_ALWAYS_MASK))) == 0u32) by (bit_vector);
        return (0, edge_latched, false);
    }
    if (reg_events & EPOLLET) != 0 {
        let edge_new = interesting & !edge_latched;
        let next_latched = edge_latched | interesting;
        if edge_new == 0 {
            assert((0u32 & !(ready_bits & (reg_events | EPOLL_ALWAYS_MASK))) == 0u32) by (bit_vector);
            return (0, next_latched, false);
        }
        let next_disarmed = (reg_events & EPOLLONESHOT) != 0;
        assert((interesting & !interesting) == 0u32) by (bit_vector);
        (interesting, next_latched, next_disarmed)
    } else {
        let next_disarmed = (reg_events & EPOLLONESHOT) != 0;
        assert((interesting & !interesting) == 0u32) by (bit_vector);
        (interesting, edge_latched, next_disarmed)
    }
}

pub fn smoke_checks() {
    assert(EPOLLPRI == 0x0002u32);
    assert((EPOLLERR | EPOLLHUP) == 0x0018u32) by (bit_vector);
    assert(EPOLL_ALWAYS_MASK == 0x0018u32);
    assert(PROC_DEV_PTS_MAJOR == 136u32);
    assert(PROC_DEV_RTC_MAJOR == 254u32);
    assert(PROC_DEV_VIRTBLK_MAJOR == 253u32);
    assert(MAX_EPOLL_NEST_DEPTH == 4usize);
    assert((0x4000_0500u32 & !INOTIFY_ALLOWED_MASK) == 0u32) by (bit_vector);
    assert((0x4000_0500u32 & IN_ALL_EVENTS) != 0u32) by (bit_vector);
    assert(spec_next_mount_gen(0u64) == 1u64);
    assert(spec_next_mount_gen(u64::MAX) == u64::MAX);
    assert(spec_mount_gen_changed(1u64, 0u64));
    assert(!spec_mount_gen_changed(1u64, 1u64));
}

} // verus!

fn main() {}
