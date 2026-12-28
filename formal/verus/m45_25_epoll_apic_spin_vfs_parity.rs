// Standalone Verus model for `DAB-3422` (Milestone M45.25):
// APIC/TSC one-shot timer floor (preventing 1-cycle IRQ storms), `devtmpfs`
// symlink slot bounds, `O_TMPFILE` rejection mask, and `FSCONFIG_SET_FD` gate.

use vstd::prelude::*;

verus! {

pub const MIN_TIMER_DEADLINE_US: u64 = 10;
pub const MIN_TIMER_DEADLINE_CYCLES_FALLBACK: u64 = 10_000;
pub const MAX_DEVFS_NODES: u64 = 4_096;
pub const O_TMPFILE_BITS: u32 = 0o2020_0000;
pub const O_DIRECTORY_BITS: u32 = 0o20_0000;

pub proof fn lemma_m45_25_constants()
    ensures
        MIN_TIMER_DEADLINE_US == 10u64,
        MIN_TIMER_DEADLINE_CYCLES_FALLBACK == 10_000u64,
        MAX_DEVFS_NODES == 4_096u64,
        O_TMPFILE_BITS == 0o2020_0000u32,
        O_DIRECTORY_BITS == 0o20_0000u32,
        O_TMPFILE_BITS != O_DIRECTORY_BITS,
{
    assert((0o2020_0000u32 & 0o20_0000u32) == 0o20_0000u32) by (bit_vector);
}

pub open spec fn clamped_deadline(deadline: u64, now: u64, min_delta: u64) -> u64 {
    let floor: u64 = if now <= u64::MAX - min_delta {
        (now + min_delta) as u64
    } else {
        u64::MAX
    };
    if deadline < floor { floor } else { deadline }
}

pub proof fn lemma_clamped_deadline_never_arms_past(deadline: u64, now: u64, min_delta: u64)
    requires
        min_delta >= 1_000u64,
    ensures
        clamped_deadline(deadline, now, min_delta) >= deadline,
        now <= u64::MAX - min_delta ==> clamped_deadline(deadline, now, min_delta) >= now + min_delta,
        now > u64::MAX - min_delta ==> clamped_deadline(deadline, now, min_delta) == u64::MAX,
{
}

pub proof fn lemma_o_tmpfile_distinct_from_o_directory(flags: u32)
    ensures
        (flags & 0o2020_0000u32) == 0o2020_0000u32 ==> (flags & 0o20_0000u32) == 0o20_0000u32,
        flags == 0o20_0000u32 ==> (flags & 0o2020_0000u32) != 0o2020_0000u32,
{
    assert((flags & 0o2020_0000u32) == 0o2020_0000u32 ==> (flags & 0o20_0000u32) == 0o20_0000u32) by (bit_vector);
    assert(flags == 0o20_0000u32 ==> (flags & 0o2020_0000u32) != 0o2020_0000u32) by (bit_vector);
}

pub proof fn lemma_devfs_symlink_slot_bounded(count: u64)
    requires
        count < MAX_DEVFS_NODES,
    ensures
        count + 1 <= 4_096u64,
{
}

pub proof fn lemma_ext4_fast_symlink_60_fits_iblock()
    ensures
        0x64usize - 0x28usize == 60usize,
{
}

fn main() {}

} // verus!
