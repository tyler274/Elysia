//! Unbounded Verus invariants for `elysian-oci-containment` (`DAB-599`, `Refs DAB-654, DAB-759`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod oci_zfs_containment_invariants {
    use vstd::prelude::*;

    pub const FORBIDDEN_CAPS: u64 =
        (1u64 << 59) | (1u64 << 60) | (1u64 << 61) | (1u64 << 62) | (1u64 << 63);

    pub const TIER1_CEILING: u64 = 0x7fu64;
    pub const TIER2_CEILING: u64 = 0x6fu64;
    pub const TIER3_CEILING: u64 = 0x27u64;

    pub const DS_FREE: u8 = 0;
    pub const DS_ALLOCATING: u8 = 1;
    pub const DS_MOUNTED: u8 = 2;
    pub const DS_REAPING: u8 = 3;
    pub const DS_REAPED: u8 = 4;

    pub open spec fn ranges_disjoint(a_start: nat, a_count: nat, b_start: nat, b_count: nat) -> bool {
        a_start + a_count <= b_start || b_start + b_count <= a_start
    }

    pub open spec fn valid_subid_range(host_start: nat, count: nat, max_host_id: nat) -> bool {
        host_start >= 1 && count >= 1 && host_start + count - 1 <= max_host_id
    }

    pub open spec fn valid_ds_transition(from: u8, to: u8) -> bool {
        (from == DS_FREE && to == DS_ALLOCATING)
            || (from == DS_ALLOCATING && to == DS_MOUNTED)
            || (from == DS_ALLOCATING && to == DS_REAPING)
            || (from == DS_MOUNTED && to == DS_REAPING)
            || (from == DS_REAPING && to == DS_REAPED)
            || (from == DS_REAPED && to == DS_FREE)
    }

    pub proof fn lemma_subid_disjoint_symmetric(a_start: nat, a_count: nat, b_start: nat, b_count: nat)
        ensures
            ranges_disjoint(a_start, a_count, b_start, b_count)
                <==> ranges_disjoint(b_start, b_count, a_start, a_count),
    {
    }

    pub proof fn lemma_subid_excludes_host_root(host_start: nat, count: nat, max_host_id: nat)
        requires
            valid_subid_range(host_start, count, max_host_id),
        ensures
            host_start != 0,
            host_start + count > host_start,
            host_start + count - 1 <= max_host_id,
    {
    }

    pub proof fn lemma_tier_ceilings_monotone_and_safe()
        ensures
            (TIER3_CEILING & !TIER2_CEILING) == 0,
            (TIER2_CEILING & !TIER1_CEILING) == 0,
            (TIER1_CEILING & FORBIDDEN_CAPS) == 0,
            (TIER2_CEILING & FORBIDDEN_CAPS) == 0,
            (TIER3_CEILING & FORBIDDEN_CAPS) == 0,
    {
        assert((TIER3_CEILING & !TIER2_CEILING) == 0) by (bit_vector);
        assert((TIER2_CEILING & !TIER1_CEILING) == 0) by (bit_vector);
        assert((TIER1_CEILING & FORBIDDEN_CAPS) == 0) by (bit_vector);
        assert((TIER2_CEILING & FORBIDDEN_CAPS) == 0) by (bit_vector);
        assert((TIER3_CEILING & FORBIDDEN_CAPS) == 0) by (bit_vector);
    }

    pub proof fn lemma_effective_caps_intersection_monotone(
        req: u64,
        sec: u64,
        ll: u64,
        cap: u64,
        tier_ceil: u64,
    )
        requires
            (tier_ceil & FORBIDDEN_CAPS) == 0,
        ensures
            ({
                let eff = req & sec & ll & cap & tier_ceil;
                (eff & !req) == 0
                    && (eff & !sec) == 0
                    && (eff & !ll) == 0
                    && (eff & !cap) == 0
                    && (eff & !tier_ceil) == 0
                    && (eff & FORBIDDEN_CAPS) == 0
            }),
    {
        assert(((req & sec & ll & cap & tier_ceil) & !req) == 0) by (bit_vector);
        assert(((req & sec & ll & cap & tier_ceil) & !sec) == 0) by (bit_vector);
        assert(((req & sec & ll & cap & tier_ceil) & !ll) == 0) by (bit_vector);
        assert(((req & sec & ll & cap & tier_ceil) & !cap) == 0) by (bit_vector);
        assert(((req & sec & ll & cap & tier_ceil) & !tier_ceil) == 0) by (bit_vector);
        assert((tier_ceil & FORBIDDEN_CAPS) == 0 ==> ((req & sec & ll & cap & tier_ceil) & FORBIDDEN_CAPS) == 0) by (bit_vector);
    }

    pub proof fn lemma_dataset_reap_required_before_recycle()
        ensures
            !valid_ds_transition(DS_ALLOCATING, DS_FREE),
            !valid_ds_transition(DS_MOUNTED, DS_FREE),
            !valid_ds_transition(DS_REAPING, DS_FREE),
            valid_ds_transition(DS_REAPED, DS_FREE),
            valid_ds_transition(DS_ALLOCATING, DS_REAPING),
            valid_ds_transition(DS_MOUNTED, DS_REAPING),
            valid_ds_transition(DS_REAPING, DS_REAPED),
    {
    }

    pub proof fn lemma_dataset_pool_conservation_acquire(
        free: nat,
        alloc: nat,
        mounted: nat,
        reaping: nat,
        reaped: nat,
        n: nat,
    )
        requires
            free + alloc + mounted + reaping + reaped == n,
            free >= 1,
        ensures
            (free - 1) + (alloc + 1) + mounted + reaping + reaped == n,
    {
    }

    pub proof fn lemma_dataset_pool_conservation_recycle(
        free: nat,
        alloc: nat,
        mounted: nat,
        reaping: nat,
        reaped: nat,
        n: nat,
    )
        requires
            free + alloc + mounted + reaping + reaped == n,
            reaped >= 1,
        ensures
            (free + 1) + alloc + mounted + reaping + (reaped - 1) == n,
    {
    }

    pub proof fn lemma_license_allowlist_fail_closed(tag: u8)
        requires
            tag <= 8,
        ensures
            (tag <= 5) <==> !(tag == 6 || tag == 7 || tag == 8),
    {
    }
}

fn main() {}

} // verus!
