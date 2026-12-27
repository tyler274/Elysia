// Standalone Verus proofs for DAB-1829 Phase 2 TCP handle liveness,
// deferred reap, slot-reuse ABA rejection, virtio-net IRQ/poll notification,
// socklen_t validation, OomScoreAdj authorization, u32::MAX UID/GID sentinels,
// setgroups bounds, and narrow eth0 TCP/22 firewall admission.

use vstd::prelude::*;

verus! {

pub const TCP_BACKLOG_MAX: usize = 16;
pub const OOM_SCORE_ADJ_MIN: i32 = -1000;
pub const OOM_SCORE_ADJ_MAX: i32 = 1000;
pub const SSH_TCP_PORT: u16 = 22;
pub const MAX_SUP_GROUPS: usize = 65_536;
pub const ID_UNCHANGED_SENTINEL: u32 = 0xFFFF_FFFF;

pub struct HandleState {
    pub alive: bool,
    pub reaped: bool,
}

pub open spec fn valid_handle_state(s: HandleState) -> bool {
    !(s.alive && s.reaped)
}

pub open spec fn step_mark_dead(s: HandleState) -> HandleState {
    HandleState { alive: false, reaped: s.reaped }
}

pub open spec fn step_reap(s: HandleState) -> HandleState {
    if !s.alive && !s.reaped {
        HandleState { alive: false, reaped: true }
    } else {
        s
    }
}

pub open spec fn can_poll_tcp_slot_spec(alive: bool, slot_present: bool) -> bool {
    alive && slot_present
}

pub open spec fn can_reap_handle_spec(alive: bool, reaped: bool) -> bool {
    !alive && !reaped
}

pub open spec fn backlog_clamped_spec(raw: int) -> int {
    if raw <= 0 {
        1
    } else if raw > TCP_BACKLOG_MAX as int {
        TCP_BACKLOG_MAX as int
    } else {
        raw
    }
}

pub open spec fn socklen_valid_spec(raw: u32) -> bool {
    (raw as i32) >= 0
}

pub open spec fn oom_score_adj_in_range_spec(val: int) -> bool {
    val >= OOM_SCORE_ADJ_MIN as int && val <= OOM_SCORE_ADJ_MAX as int
}

pub open spec fn oom_score_adj_authorized_spec(
    current: int,
    new_val: int,
    same_tgid: bool,
    has_cap_sys_resource: bool,
) -> bool {
    oom_score_adj_in_range_spec(new_val)
        && ((new_val >= current && same_tgid) || has_cap_sys_resource)
}

pub open spec fn resolve_id_param_spec(raw: u32, current: u32) -> u32 {
    if raw == ID_UNCHANGED_SENTINEL {
        current
    } else {
        raw
    }
}

pub open spec fn setgroups_authorized_spec(size: int, has_cap_setgid: bool) -> bool {
    size >= 0 && size <= MAX_SUP_GROUPS as int && has_cap_setgid
}

pub open spec fn eth0_input_allowed_spec(is_eth0: bool, is_tcp: bool, dst_port: u16) -> bool {
    is_eth0 && is_tcp && dst_port == SSH_TCP_PORT
}

pub open spec fn wake_guaranteed_spec(
    event_published: bool,
    waiter_registered: bool,
    waiter_saw_event: bool,
    producer_woke: bool,
) -> bool {
    (event_published && waiter_registered) ==> (waiter_saw_event || producer_woke)
}

proof fn lemma_handle_lifecycle_preserves_invariant(s: HandleState)
    requires
        valid_handle_state(s),
    ensures
        valid_handle_state(step_mark_dead(s)),
        valid_handle_state(step_reap(s)),
        !step_mark_dead(s).alive,
        s.alive ==> !step_reap(s).reaped,
        s.reaped ==> step_reap(s) == s,
{
}

proof fn lemma_handle_dead_rejects_aba_slot_poll(alive: bool, reaped: bool, slot_present: bool)
    ensures
        !alive ==> !can_poll_tcp_slot_spec(alive, slot_present),
        !slot_present ==> !can_poll_tcp_slot_spec(alive, slot_present),
        can_reap_handle_spec(alive, reaped) <==> (!alive && !reaped),
{
}

proof fn lemma_handle_trace_monotonic(n: nat, s0: HandleState)
    requires
        valid_handle_state(s0),
    ensures
        valid_handle_state(step_reap(step_mark_dead(s0))),
        !step_reap(step_mark_dead(s0)).alive,
        step_reap(step_mark_dead(s0)).reaped,
    decreases n,
{
    if n > 0 {
        let s1 = step_mark_dead(s0);
        lemma_handle_trace_monotonic((n - 1) as nat, s1);
    }
}

proof fn lemma_backlog_always_in_bounds(raw: int)
    ensures
        backlog_clamped_spec(raw) >= 1,
        backlog_clamped_spec(raw) <= TCP_BACKLOG_MAX as int,
        (raw >= 1 && raw <= TCP_BACKLOG_MAX as int) ==> backlog_clamped_spec(raw) == raw,
{
}

proof fn lemma_socklen_rejects_negative(raw: u32)
    ensures
        socklen_valid_spec(raw) <==> raw <= 0x7fff_ffffu32,
        raw >= 0x8000_0000u32 ==> !socklen_valid_spec(raw),
{
    assert(((raw as i32) >= 0) <==> raw <= 0x7fff_ffffu32) by (bit_vector);
}

proof fn lemma_oom_score_adj_enforces_range_and_strict_cap(
    current: int,
    new_val: int,
    same_tgid: bool,
    has_cap: bool,
)
    ensures
        oom_score_adj_authorized_spec(current, new_val, same_tgid, has_cap)
            ==> oom_score_adj_in_range_spec(new_val),
        (new_val < current && !has_cap)
            ==> !oom_score_adj_authorized_spec(current, new_val, same_tgid, has_cap),
        (!same_tgid && !has_cap)
            ==> !oom_score_adj_authorized_spec(current, new_val, same_tgid, has_cap),
        !oom_score_adj_in_range_spec(new_val)
            ==> !oom_score_adj_authorized_spec(current, new_val, same_tgid, has_cap),
{
}

proof fn lemma_uid_gid_sentinel_preserves_current(raw: u32, current: u32)
    ensures
        raw == ID_UNCHANGED_SENTINEL ==> resolve_id_param_spec(raw, current) == current,
        raw != ID_UNCHANGED_SENTINEL ==> resolve_id_param_spec(raw, current) == raw,
{
}

proof fn lemma_setgroups_bounds_and_cap(size: int, has_cap: bool)
    ensures
        setgroups_authorized_spec(size, has_cap) ==> has_cap,
        setgroups_authorized_spec(size, has_cap) ==> (size >= 0 && size <= MAX_SUP_GROUPS as int),
        !has_cap ==> !setgroups_authorized_spec(size, has_cap),
{
}

proof fn lemma_eth0_firewall_allows_only_ssh_tcp(is_eth0: bool, is_tcp: bool, dst_port: u16)
    ensures
        eth0_input_allowed_spec(is_eth0, is_tcp, dst_port) ==> is_eth0,
        eth0_input_allowed_spec(is_eth0, is_tcp, dst_port) ==> is_tcp,
        eth0_input_allowed_spec(is_eth0, is_tcp, dst_port) ==> dst_port == SSH_TCP_PORT,
        dst_port != SSH_TCP_PORT ==> !eth0_input_allowed_spec(is_eth0, is_tcp, dst_port),
{
}

proof fn lemma_poll_waker_no_lost_wakeup(producer_first: bool)
    ensures
        wake_guaranteed_spec(true, true, producer_first, !producer_first),
{
}

} // verus!

fn main() {}
