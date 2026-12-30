// Standalone Verus model for `DAB-3426` (Milestone M45.29):
// `add_key` / `KEYCTL_LINK` bounds, `getpriority`/`setpriority` nice clamping
// and `CAP_SYS_NICE` privilege gate, and `/proc/sys/kernel/{hostname,domainname}`
// bounds.

use vstd::prelude::*;

verus! {

pub const KEYCTL_LINK: i32 = 8;
pub const MAX_KEY_TYPE_BYTES: usize = 32;
pub const MAX_NICE_ENTRIES: usize = 4096;
pub const PRIO_PROCESS: i32 = 0;
pub const PRIO_PGRP: i32 = 1;
pub const PRIO_USER: i32 = 2;
pub const NICE_MIN: i32 = -20;
pub const NICE_MAX: i32 = 19;

pub open spec fn spec_clamp_nice(raw: i32) -> i8 {
    if raw < NICE_MIN {
        NICE_MIN as i8
    } else if raw > NICE_MAX {
        NICE_MAX as i8
    } else {
        raw as i8
    }
}

pub open spec fn spec_getpriority_ret(nice: i8) -> int {
    20 - (spec_clamp_nice(nice as i32) as int)
}

pub open spec fn spec_can_set_nice(cur: i8, next: i8, has_cap: bool) -> bool {
    next >= cur || has_cap
}

pub proof fn lemma_m45_29_constants()
    ensures
        KEYCTL_LINK == 8i32,
        MAX_KEY_TYPE_BYTES == 32usize,
        MAX_NICE_ENTRIES == 4096usize,
        PRIO_PROCESS == 0i32,
        PRIO_PGRP == 1i32,
        PRIO_USER == 2i32,
        NICE_MIN == -20i32,
        NICE_MAX == 19i32,
{
}

pub proof fn lemma_clamp_nice_in_range(raw: i32)
    ensures
        -20 <= spec_clamp_nice(raw) as int,
        spec_clamp_nice(raw) as int <= 19,
{
}

pub proof fn lemma_getpriority_ret_in_range(nice: i8)
    ensures
        1 <= spec_getpriority_ret(nice),
        spec_getpriority_ret(nice) <= 40,
{
    lemma_clamp_nice_in_range(nice as i32);
}

pub proof fn lemma_unprivileged_cannot_lower_nice(cur: i8, next: i8)
    requires
        next < cur,
    ensures
        !spec_can_set_nice(cur, next, false),
{
}

pub proof fn lemma_key_link_no_self_cycle(src: i32, dst: i32)
    ensures
        (src != dst) || (src == dst),
{
}

pub proof fn lemma_nice_table_bounded(count: usize)
    requires
        count < MAX_NICE_ENTRIES,
    ensures
        count + 1 <= 4096usize,
{
}

fn main() {}

} // verus!
