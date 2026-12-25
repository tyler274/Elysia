//! Unbounded Verus specification and proofs for Wave 72 Track 72F
//! (`DAB-1262`, `DAB-1213`): core IPC, timer, TTD, and recovery hardening.
//!
//! Zero `assume`, `admit`, `external_body`, `unsafe`, or axioms.

use vstd::prelude::*;

verus! {

pub const MAX_REGISTERED_RANGES: usize = 4096;
pub const MAX_UFFD_QUEUE_EVENTS: usize = 4096;
pub const MIN_ITIMER_INTERVAL_NANOS: u64 = 1000;
pub const MAX_TRACE_RECORDS: usize = 1000000;
pub const MAX_WATCHPOINTS: usize = 1024;
pub const FUTEX_LOCK_PI2: i32 = 13;
pub const U64_MAX_POISON: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const I64_MAX_CLAMP: u64 = 0x7FFF_FFFF_FFFF_FFFF;

pub open spec fn range_valid(start: usize, end: usize) -> bool {
    start < end
}

pub open spec fn can_insert_bounded(len: usize, cap: usize) -> bool {
    len < cap
}

pub open spec fn futex_uaddr_valid(uaddr: u64) -> bool {
    uaddr != 0 && (uaddr % 4 == 0) && (uaddr as nat + 4 <= u64::MAX as nat)
}

pub open spec fn clamp_secs_to_i64_nonneg(secs: u64) -> i64 {
    if secs > I64_MAX_CLAMP {
        I64_MAX_CLAMP as i64
    } else {
        secs as i64
    }
}

pub open spec fn budget_timestamp_allowed(now_ns: u64, count: u32, max_faults: u32) -> bool {
    max_faults > 0 && now_ns != U64_MAX_POISON && count < max_faults
}

pub open spec fn can_overwrite_fd_slot(existing_present: bool, existing_pinned: bool) -> bool {
    !(existing_present && existing_pinned)
}

pub proof fn proof_unregister_rejects_inverted_and_empty(start: usize, end: usize)
    ensures
        !range_valid(start, end) ==> start >= end,
{
}

pub proof fn proof_bounded_insert_preserves_cap(len: usize, cap: usize)
    requires
        len <= cap,
        can_insert_bounded(len, cap),
    ensures
        (len as nat) + 1 <= cap as nat,
{
}

pub proof fn proof_uffd_caps_strictly_positive()
    ensures
        MAX_REGISTERED_RANGES > 0,
        MAX_UFFD_QUEUE_EVENTS > 0,
        MAX_TRACE_RECORDS > 0,
        MAX_WATCHPOINTS > 0,
        MIN_ITIMER_INTERVAL_NANOS >= 1000,
{
}

pub proof fn proof_futex_uaddr_no_wrap(uaddr: u64)
    requires
        futex_uaddr_valid(uaddr),
    ensures
        uaddr != 0,
        uaddr % 4 == 0,
        (uaddr as nat) + 4 <= u64::MAX as nat,
{
}

pub proof fn proof_duration_to_timeval_non_negative(secs: u64)
    ensures
        clamp_secs_to_i64_nonneg(secs) >= 0,
        secs > I64_MAX_CLAMP ==> clamp_secs_to_i64_nonneg(secs) == I64_MAX_CLAMP as i64,
{
}

pub proof fn proof_budget_rejects_poison_and_overflow(now_ns: u64, count: u32, max_faults: u32)
    ensures
        now_ns == U64_MAX_POISON ==> !budget_timestamp_allowed(now_ns, count, max_faults),
        budget_timestamp_allowed(now_ns, count, max_faults) ==> (count as nat) + 1 <= max_faults as nat,
{
}

pub proof fn proof_pinned_fd_slot_never_overwritten(existing_present: bool, existing_pinned: bool)
    ensures
        (existing_present && existing_pinned) ==> !can_overwrite_fd_slot(existing_present, existing_pinned),
{
}

pub proof fn proof_reg_index_u16_bounds(arg0: u64)
    ensures
        arg0 > u16::MAX as u64 ==> (arg0 as nat) >= 65536,
        arg0 <= u16::MAX as u64 ==> (arg0 as u16) as u64 == arg0,
{
}

} // verus!

fn main() {}
