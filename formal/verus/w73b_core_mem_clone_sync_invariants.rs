//! Verus invariants for Wave 73B core `memory`, `clone`, `exit-state`, `wait`,
//! and `sync` hardening (`DAB-1277`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub const CLONE3_MIN_ARGS_SIZE: usize = 64;
pub const CLONE3_MAX_ARGS_SIZE: usize = 4096;
pub const CLONE3_STACK_ALIGN: u64 = 16;
pub const CLONE3_MAX_SET_TID_DEPTH: u64 = 32;
pub const CLONE3_MAX_EXIT_SIGNAL: u64 = 64;
pub const POISON_PTR_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MAX_WAIT_SIGNAL: i32 = 64;
pub const WAIT_POISON_ID: u32 = 0xFFFF_FFFF;

pub open spec fn spec_wx_and_cow_safe(write: bool, execute: bool, cow: bool) -> bool {
    !(write && execute) && !(write && cow)
}

pub proof fn lemma_rwx_rejected_by_checked_wx(cow: bool)
    ensures
        !spec_wx_and_cow_safe(true, true, cow),
{
}

pub open spec fn spec_checked_overlaps(
    a_start: u64,
    a_size: u64,
    b_start: u64,
    b_size: u64,
) -> Option<bool> {
    if (a_start as int) + (a_size as int) > 0xFFFF_FFFF_FFFF_FFFFint
        || (b_start as int) + (b_size as int) > 0xFFFF_FFFF_FFFF_FFFFint
    {
        None
    } else {
        let a_end = (a_start as int) + (a_size as int);
        let b_end = (b_start as int) + (b_size as int);
        Some(!(a_end <= (b_start as int) || b_end <= (a_start as int)))
    }
}

pub proof fn lemma_checked_overlaps_symmetric(
    a_start: u64,
    a_size: u64,
    b_start: u64,
    b_size: u64,
)
    ensures
        spec_checked_overlaps(a_start, a_size, b_start, b_size)
            == spec_checked_overlaps(b_start, b_size, a_start, a_size),
{
}

pub open spec fn spec_clone3_stack_ok(stack: u64, stack_size: u64) -> bool {
    if stack == 0u64 {
        stack_size == 0u64
    } else {
        stack_size != 0u64
            && stack != POISON_PTR_64
            && (stack & 15u64) == 0u64
            && (stack as int) + (stack_size as int) <= 0xFFFF_FFFF_FFFF_FFFFint
    }
}

pub proof fn lemma_clone3_rejects_poison_and_unaligned(stack: u64, stack_size: u64)
    ensures
        !spec_clone3_stack_ok(POISON_PTR_64, stack_size),
        stack != 0u64 && (stack & 15u64) != 0u64 ==> !spec_clone3_stack_ok(stack, stack_size),
{
}

pub open spec fn spec_can_transition_lifecycle(from: u8, to: u8) -> bool {
    (from == 0u8 && to == 1u8)
        || (from == 1u8 && to == 2u8)
        || (from == 2u8 && to == 3u8)
}

pub proof fn lemma_lifecycle_monotonic_and_reaped_absorbing(from: u8, to: u8)
    ensures
        spec_can_transition_lifecycle(from, to) ==> to == from + 1u8,
        !spec_can_transition_lifecycle(3u8, to),
{
}

pub open spec fn spec_wait_signal_valid(sig: i32) -> bool {
    sig >= 1i32 && sig <= MAX_WAIT_SIGNAL
}

pub proof fn lemma_wait_signal_bounds(sig: i32)
    ensures
        spec_wait_signal_valid(sig) ==> (sig >= 1i32 && sig <= 64i32),
        !spec_wait_signal_valid(0i32),
        !spec_wait_signal_valid(65i32),
{
}

} // verus!

fn main() {}
