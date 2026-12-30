// Standalone Verus invariants for DAB-3425 (M45.28): BPF_PROG_DETACH EBADF,
// map value bounds & read-only enforcement, and bounded induction loop cap.
use vstd::prelude::*;

verus! {

pub const MAX_BOUNDED_LOOP_ITERS: u32 = 256;
pub const BPF_PROG_DETACH_ATTR_SIZE_V1: usize = 20;

pub open spec fn spec_detach_fd_ok(target_fd: i32) -> bool {
    target_fd >= 0i32
}

pub fn check_detach_fd(target_fd: i32) -> (ok: bool)
    ensures
        ok <==> spec_detach_fd_ok(target_fd),
{
    target_fd >= 0i32
}

pub open spec fn spec_map_value_access_ok(
    nullable: bool,
    read_only: bool,
    is_write: bool,
    off: u64,
    size: u64,
    value_size: u32,
) -> bool {
    !nullable
        && !(is_write && read_only)
        && (off as int + size as int <= value_size as int)
}

pub fn check_map_value_access(
    nullable: bool,
    read_only: bool,
    is_write: bool,
    off: u64,
    size: u64,
    value_size: u32,
) -> (ok: bool)
    ensures
        ok <==> spec_map_value_access_ok(nullable, read_only, is_write, off, size, value_size),
        nullable ==> !ok,
        (is_write && read_only) ==> !ok,
{
    if nullable || (is_write && read_only) {
        return false;
    }
    match off.checked_add(size) {
        Some(end) => end <= value_size as u64,
        None => false,
    }
}

pub open spec fn spec_loop_progress_ok(
    prev_umin: u64,
    prev_umax: u64,
    umin: u64,
    umax: u64,
    hits: u32,
) -> bool {
    hits < MAX_BOUNDED_LOOP_ITERS
        && umin <= umax
        && ((umin > prev_umin && (umin == umax || umax <= prev_umax))
            || (umax < prev_umax && (umin == umax || umin >= prev_umin)))
}

pub fn check_loop_progress(
    prev_umin: u64,
    prev_umax: u64,
    umin: u64,
    umax: u64,
    hits: u32,
) -> (ok: bool)
    ensures
        ok <==> spec_loop_progress_ok(prev_umin, prev_umax, umin, umax, hits),
{
    hits < MAX_BOUNDED_LOOP_ITERS
        && umin <= umax
        && ((umin > prev_umin && (umin == umax || umax <= prev_umax))
            || (umax < prev_umax && (umin == umax || umin >= prev_umin)))
}

pub fn smoke_checks() {
    let bad_fd = check_detach_fd(-1);
    assert(!bad_fd);
    let ok_fd = check_detach_fd(3);
    assert(ok_fd);
    let ok_rd = check_map_value_access(false, true, false, 8, 4, 16);
    assert(ok_rd);
    let bad_ro = check_map_value_access(false, true, true, 0, 4, 16);
    assert(!bad_ro);
    let bad_null = check_map_value_access(true, false, false, 0, 4, 16);
    assert(!bad_null);
    let bad_oob = check_map_value_access(false, false, false, 12, 8, 16);
    assert(!bad_oob);
    let ok_loop = check_loop_progress(0, 3, 1, 3, 1);
    assert(ok_loop);
    let bad_loop = check_loop_progress(1, 3, 1, 3, 2);
    assert(!bad_loop);
}

} // verus!

fn main() {}
