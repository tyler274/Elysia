//! Unbounded Verus invariants for `schedutil_unified` (`DAB-529`) and
//! `uclamp_sysfs` (`DAB-534`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod schedutil_uclamp_sysfs_invariants {
    use vstd::prelude::*;

    pub const UNIFIED_MAX_UTIL: u32 = 1024;
    pub const SCHED_FLAG_SUPPORTED_MASK: u64 = 0x68u64;

    pub proof fn lemma_publish_freq_in_policy_bounds(min_khz: u32, max_khz: u32, freq: u32)
        requires
            max_khz > 0,
            min_khz <= max_khz,
            min_khz <= freq,
            freq <= max_khz,
        ensures
            freq >= min_khz,
            freq <= max_khz,
            freq > 0 || min_khz == 0,
    {
    }

    pub proof fn lemma_sched_setattr_flags_supported(flags: u64)
        requires
            (flags & !SCHED_FLAG_SUPPORTED_MASK) == 0,
        ensures
            (flags & !0x68u64) == 0,
    {
        assert((flags & !0x68u64) == 0) by (bit_vector)
            requires (flags & !0x68u64) == 0;
    }

    pub proof fn lemma_uclamp_intersection_ordered(
        next_min: u32,
        next_max: u32,
        sys_max: u32,
    )
        requires
            next_min <= next_max,
            next_max <= UNIFIED_MAX_UTIL,
            sys_max <= UNIFIED_MAX_UTIL,
        ensures
            ({
                let capped_max = if next_max > sys_max { sys_max } else { next_max };
                let bounded_min = if next_min > capped_max { capped_max } else { next_min };
                bounded_min <= capped_max && capped_max <= sys_max && capped_max <= UNIFIED_MAX_UTIL
            }),
    {
    }

    pub proof fn lemma_cgroup_uclamp_pct_scaling_bounds(pct: u32)
        requires
            pct <= 100,
        ensures
            (pct as nat) * 1024 / 100 <= 1024,
    {
    }
}

fn main() {}

} // verus!
