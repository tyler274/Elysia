use vstd::prelude::*;

verus! {

spec const MAX_PID_DECIMAL_LEN: usize = 10;
spec const UCLAMP_BUCKETS: usize = 20;
spec const UCLAMP_BUCKET_DELTA: u32 = 51;
spec const SCHED_CAPACITY_SCALE: u32 = 1024;
spec const O_ACCMODE_MASK: u32 = 3;

spec fn merge_flags_spec(cur: u32, req: u32, mutable: u32) -> u32 {
    (cur & !mutable) | (req & mutable)
}

proof fn lemma_merge_flags_preserves_immutable(cur: u32, req: u32, mutable: u32)
    ensures
        (merge_flags_spec(cur, req, mutable) & !mutable) == (cur & !mutable),
{
    assert((merge_flags_spec(cur, req, mutable) & !mutable) == (cur & !mutable)) by (bit_vector);
}

proof fn lemma_merge_flags_sets_mutable(cur: u32, req: u32, mutable: u32)
    ensures
        (merge_flags_spec(cur, req, mutable) & mutable) == (req & mutable),
{
    assert((merge_flags_spec(cur, req, mutable) & mutable) == (req & mutable)) by (bit_vector);
}

proof fn lemma_access_mode_bounded(flags: u32)
    ensures
        (flags & O_ACCMODE_MASK) <= O_ACCMODE_MASK,
{
    assert((flags & O_ACCMODE_MASK) <= O_ACCMODE_MASK) by (bit_vector);
}

spec fn branchless_frsize_spec(block_size: u64, fragment_size: u64) -> u64 {
    let sel: u64 = if fragment_size == 0 { u64::MAX } else { 0u64 };
    (block_size & sel) | (fragment_size & !sel)
}

proof fn lemma_branchless_frsize_equiv(block_size: u64, fragment_size: u64)
    ensures
        branchless_frsize_spec(block_size, fragment_size) ==
            if fragment_size == 0 { block_size } else { fragment_size },
{
    assert(branchless_frsize_spec(block_size, fragment_size) ==
        if fragment_size == 0 { block_size } else { fragment_size }) by (bit_vector);
}

spec fn clamp_khz_spec(target: u32, min_khz: u32, max_khz: u32) -> u32 {
    if target < min_khz {
        min_khz
    } else if target > max_khz {
        max_khz
    } else {
        target
    }
}

proof fn lemma_clamp_khz_in_bounds(target: u32, min_khz: u32, max_khz: u32)
    requires
        min_khz <= max_khz,
    ensures
        min_khz <= clamp_khz_spec(target, min_khz, max_khz),
        clamp_khz_spec(target, min_khz, max_khz) <= max_khz,
{
}

proof fn lemma_pid_nine_digits_never_overflows_i32(acc: u64)
    requires
        acc <= 999_999_999u64,
    ensures
        acc <= i32::MAX as u64,
{
}

proof fn lemma_uclamp_magic_reciprocal_matches_div51(v: u32)
    requires
        v < SCHED_CAPACITY_SCALE,
    ensures
        (((v * 1286u32) as u32) >> 16) <= UCLAMP_BUCKETS as u32,
        (((v * 1286u32) as u32) >> 16) == v / UCLAMP_BUCKET_DELTA,
{
    assert(v < 1024u32 ==> (((v * 1286u32) as u32) >> 16) <= 20u32) by (bit_vector);
    assert(v < 1024u32 ==> (((v * 1286u32) as u32) >> 16) == v / 51u32) by (bit_vector);
}

proof fn lemma_seek_checked_add_non_negative(base: u64, delta: u64)
    requires
        base <= u64::MAX - delta,
    ensures
        base + delta >= base,
        base + delta <= u64::MAX,
{
}

proof fn lemma_seek_checked_sub_bounded(base: u64, mag: u64)
    requires
        mag <= base,
    ensures
        base - mag <= base,
{
}

proof fn lemma_non_vacuity()
    ensures
        MAX_PID_DECIMAL_LEN == 10,
        UCLAMP_BUCKETS == 20,
        UCLAMP_BUCKET_DELTA == 51,
        SCHED_CAPACITY_SCALE == 1024,
        O_ACCMODE_MASK == 3,
        branchless_frsize_spec(4096, 0) == 4096,
        branchless_frsize_spec(4096, 512) == 512,
        clamp_khz_spec(100, 800, 5300) == 800,
        clamp_khz_spec(9000, 800, 5300) == 5300,
{
    lemma_branchless_frsize_equiv(4096, 0);
    lemma_branchless_frsize_equiv(4096, 512);
}

} // verus!

fn main() {}
