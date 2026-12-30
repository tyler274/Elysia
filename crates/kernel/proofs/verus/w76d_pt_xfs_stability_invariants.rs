use vstd::prelude::*;

verus! {

pub const AP_SECOND_SIPI_TIMEOUT_US: u64 = 5_000_000;
pub const XFS_SB_SECTOR_SIZE: u64 = 512;
pub const XFS_DINODE_SIZE_V3: u64 = 512;
pub const XLOG_REC_HEADER_SIZE: u64 = 32;
pub const XFS_MAX_NAME_LEN: u64 = 255;

pub open spec fn spec_smp_stop_after_timeout(booted: bool, cpu_idx: u64) -> (bool, bool) {
    // Returns (keep_booting_next_ap, overwrite_shared_params_allowed).
    if booted {
        (true, true)
    } else {
        (false, false)
    }
}

pub open spec fn spec_waker_op_safe(lock_held: bool) -> bool {
    !lock_held
}

pub open spec fn spec_cbs_up_peer_ran(prev_peer_ran: bool, peer: u64, sibling: u64) -> bool {
    prev_peer_ran || (peer > sibling)
}

pub open spec fn spec_ag_conservation(ag_len: u64, meta: u64, used: u64, free: u64) -> bool {
    (meta as int) + (used as int) + (free as int) == (ag_len as int)
}

pub open spec fn spec_ag_alloc(ag_len: u64, meta: u64, used: u64, free: u64, delta: u64) -> Option<(u64, u64)> {
    if !spec_ag_conservation(ag_len, meta, used, free) || delta > free {
        None
    } else {
        Some(((used + delta) as u64, (free - delta) as u64))
    }
}

pub open spec fn spec_ag_free(ag_len: u64, meta: u64, used: u64, free: u64, delta: u64) -> Option<(u64, u64)> {
    if !spec_ag_conservation(ag_len, meta, used, free) || delta > used {
        None
    } else {
        Some(((used - delta) as u64, (free + delta) as u64))
    }
}

pub open spec fn spec_ranges_overlap(start_a: u64, len_a: u64, start_b: u64, len_b: u64) -> bool {
    if len_a == 0 || len_b == 0 {
        false
    } else {
        let end_a = (start_a as int) + (len_a as int);
        let end_b = (start_b as int) + (len_b as int);
        if end_a > (u64::MAX as int) || end_b > (u64::MAX as int) {
            true
        } else {
            (start_a as int) < end_b && (start_b as int) < end_a
        }
    }
}

pub open spec fn spec_log_expected_len(payload_len: u32) -> u64 {
    (XLOG_REC_HEADER_SIZE + (payload_len as u64)) as u64
}

pub open spec fn spec_lsn_strictly_increasing(prev_lsn: u64, next_lsn: u64) -> bool {
    next_lsn > prev_lsn
}

pub open spec fn spec_xfs_sb_len_valid(buf_len: u64) -> bool {
    buf_len >= XFS_SB_SECTOR_SIZE
}

pub open spec fn spec_xfs_name_len_valid(name_len: u64) -> bool {
    name_len >= 1 && name_len <= XFS_MAX_NAME_LEN
}

proof fn smp_timeout_never_overwrites_shared_params(cpu_idx: u64)
    ensures
        spec_smp_stop_after_timeout(false, cpu_idx) == (false, false),
{
}

proof fn smp_booted_ap_allows_next_ap(cpu_idx: u64)
    ensures
        spec_smp_stop_after_timeout(true, cpu_idx) == (true, true),
{
}

proof fn kbuf_waker_wake_and_drop_require_unlocked(lock_held: bool)
    ensures
        spec_waker_op_safe(lock_held) <==> !lock_held,
{
}

proof fn cbs_up_peer_progress_preserved(prev: bool, peer: u64, sibling: u64)
    ensures
        prev ==> spec_cbs_up_peer_ran(prev, peer, sibling),
        peer > sibling ==> spec_cbs_up_peer_ran(prev, peer, sibling),
        (!prev && peer <= sibling) ==> !spec_cbs_up_peer_ran(prev, peer, sibling),
{
}

proof fn ag_alloc_preserves_conservation(
    ag_len: u64,
    meta: u64,
    used: u64,
    free: u64,
    delta: u64,
    new_used: u64,
    new_free: u64,
)
    requires
        spec_ag_alloc(ag_len, meta, used, free, delta) == Some((new_used, new_free)),
    ensures
        spec_ag_conservation(ag_len, meta, new_used, new_free),
        new_used >= used,
        new_free <= free,
{
}

proof fn ag_free_preserves_conservation(
    ag_len: u64,
    meta: u64,
    used: u64,
    free: u64,
    delta: u64,
    new_used: u64,
    new_free: u64,
)
    requires
        spec_ag_free(ag_len, meta, used, free, delta) == Some((new_used, new_free)),
    ensures
        spec_ag_conservation(ag_len, meta, new_used, new_free),
        new_used <= used,
        new_free >= free,
{
}

proof fn ag_alloc_over_free_rejected(ag_len: u64, meta: u64, used: u64, free: u64, delta: u64)
    requires
        delta > free,
    ensures
        spec_ag_alloc(ag_len, meta, used, free, delta).is_none(),
{
}

proof fn ag_free_over_used_rejected(ag_len: u64, meta: u64, used: u64, free: u64, delta: u64)
    requires
        delta > used,
    ensures
        spec_ag_free(ag_len, meta, used, free, delta).is_none(),
{
}

proof fn extent_overflow_interval_fails_closed(start_a: u64, len_a: u64, start_b: u64, len_b: u64)
    requires
        len_a > 0,
        len_b > 0,
        (start_a as int) + (len_a as int) > (u64::MAX as int),
    ensures
        spec_ranges_overlap(start_a, len_a, start_b, len_b),
{
}

proof fn extent_adjacent_intervals_disjoint(start_a: u64, len_a: u64, len_b: u64)
    requires
        len_a > 0,
        len_b > 0,
        (start_a as int) + (len_a as int) + (len_b as int) <= (u64::MAX as int),
    ensures
        !spec_ranges_overlap(start_a, len_a, (start_a + len_a) as u64, len_b),
{
}

proof fn log_expected_len_never_overflows_u64(payload_len: u32)
    ensures
        spec_log_expected_len(payload_len) >= XLOG_REC_HEADER_SIZE,
        spec_log_expected_len(payload_len) <= XLOG_REC_HEADER_SIZE + (u32::MAX as u64),
{
}

proof fn log_lsn_replay_strict_order(prev_lsn: u64, next_lsn: u64)
    requires
        spec_lsn_strictly_increasing(prev_lsn, next_lsn),
    ensures
        prev_lsn < next_lsn,
        !spec_lsn_strictly_increasing(next_lsn, prev_lsn),
{
}

proof fn xfs_sb_truncation_rejected(buf_len: u64)
    requires
        buf_len < XFS_SB_SECTOR_SIZE,
    ensures
        !spec_xfs_sb_len_valid(buf_len),
{
}

proof fn xfs_name_len_bounds(name_len: u64)
    requires
        name_len == 0 || name_len > XFS_MAX_NAME_LEN,
    ensures
        !spec_xfs_name_len_valid(name_len),
{
}

} // verus!

fn main() {}
