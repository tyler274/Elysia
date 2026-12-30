//! Verus formal invariants for Wave 60 Track 60H (`DAB-1011`, `DAB-780`):
//! - `splice(2)` committed offset tracking never overshoots bytes written.
//! - `xattr` path resolution selects `Root` iff absolute, `Cwd` otherwise.
//! - `getrusage(2)` selector validation and normalized `TimeVal` conversion.

use vstd::prelude::*;

verus! {

pub const USECS_PER_SEC: i64 = 1_000_000;
pub const RUSAGE_SELF: i32 = 0;
pub const RUSAGE_CHILDREN: i32 = -1;
pub const RUSAGE_THREAD: i32 = 1;
pub const SYS_GETRUSAGE_X86_64: u32 = 98;
pub const SYS_GETRUSAGE_AARCH64: u32 = 0xa5;

pub open spec fn spec_sat_add_u64(a: u64, b: u64) -> u64 {
    if a as int + b as int > u64::MAX as int {
        u64::MAX
    } else {
        (a + b) as u64
    }
}

pub open spec fn spec_splice_commit(
    has_off: bool,
    init_off: u64,
    w1: u64,
    w2: u64,
) -> u64 {
    if has_off {
        spec_sat_add_u64(spec_sat_add_u64(init_off, w1), w2)
    } else {
        init_off
    }
}

pub proof fn lemma_splice_progress_never_overshoots(
    has_off_in: bool,
    has_off_out: bool,
    init_in: u64,
    init_out: u64,
    read_bytes: u64,
    w1: u64,
    w2: u64,
)
    requires
        w1 as int + w2 as int <= read_bytes as int,
    ensures
        has_off_in ==> spec_splice_commit(has_off_in, init_in, w1, w2)
            <= spec_sat_add_u64(init_in, read_bytes),
        has_off_out ==> spec_splice_commit(has_off_out, init_out, w1, w2)
            <= spec_sat_add_u64(init_out, read_bytes),
        has_off_in ==> spec_splice_commit(has_off_in, init_in, w1, w2) >= init_in,
        has_off_out ==> spec_splice_commit(has_off_out, init_out, w1, w2) >= init_out,
        !has_off_in ==> spec_splice_commit(has_off_in, init_in, w1, w2) == init_in,
        !has_off_out ==> spec_splice_commit(has_off_out, init_out, w1, w2) == init_out,
        spec_splice_commit(true, init_in, 0, 0) == init_in,
{
}

pub open spec fn spec_xattr_uses_cwd(is_absolute: bool) -> bool {
    !is_absolute
}

pub proof fn lemma_xattr_resolve_base_exact(is_absolute: bool)
    ensures
        spec_xattr_uses_cwd(is_absolute) <==> !is_absolute,
        !spec_xattr_uses_cwd(is_absolute) <==> is_absolute,
{
}

pub open spec fn spec_rusage_who_valid(who: i32) -> bool {
    who == RUSAGE_SELF || who == RUSAGE_CHILDREN || who == RUSAGE_THREAD
}

pub proof fn lemma_rusage_who_exact(who: i32)
    ensures
        spec_rusage_who_valid(RUSAGE_SELF),
        spec_rusage_who_valid(RUSAGE_CHILDREN),
        spec_rusage_who_valid(RUSAGE_THREAD),
        who < -1 ==> !spec_rusage_who_valid(who),
        who > 1 ==> !spec_rusage_who_valid(who),
        spec_rusage_who_valid(who) ==> (who == -1 || who == 0 || who == 1),
{
}

pub open spec fn spec_ticks_to_usec(ticks: u64, hz: u64) -> int {
    if hz == 0 {
        0
    } else {
        ((ticks as int % hz as int) * (USECS_PER_SEC as int)) / (hz as int)
    }
}

pub open spec fn spec_ticks_to_sec(ticks: u64, hz: u64) -> i64 {
    if hz == 0 {
        0
    } else if ticks / hz > i64::MAX as u64 {
        i64::MAX
    } else {
        (ticks / hz) as i64
    }
}

pub proof fn lemma_ticks_to_timeval_normalized(ticks: u64, hz: u64)
    ensures
        spec_ticks_to_sec(ticks, hz) >= 0,
        spec_ticks_to_usec(ticks, hz) >= 0,
        spec_ticks_to_usec(ticks, hz) < USECS_PER_SEC as int,
        hz == 0 ==> spec_ticks_to_sec(ticks, hz) == 0 && spec_ticks_to_usec(ticks, hz) == 0,
{
    if hz > 0 {
        let rem: int = ticks as int % hz as int;
        assert(rem >= 0);
        assert(rem < hz as int);
        assert(rem * (USECS_PER_SEC as int) < (hz as int) * (USECS_PER_SEC as int)) by (nonlinear_arith)
            requires
                rem >= 0,
                rem < hz as int,
                hz > 0,
        ;
        assert((rem * (USECS_PER_SEC as int)) / (hz as int) < USECS_PER_SEC as int) by (nonlinear_arith)
            requires
                rem >= 0,
                rem < hz as int,
                hz > 0,
                rem * (USECS_PER_SEC as int) < (hz as int) * (USECS_PER_SEC as int),
        ;
    }
}

} // verus!
