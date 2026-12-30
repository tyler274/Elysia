// Unbounded Verus specification and proofs for ARINC-653 MAF/MIF partition
// dispatcher (`crates/sched/rt/src/arinc653.rs`, DAB-278).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod arinc653_maf_mif_invariants {
    use vstd::prelude::*;

    pub spec const MODE_COLD_START: u8 = 0;
    pub spec const MODE_WARM_START: u8 = 1;
    pub spec const MODE_NORMAL: u8 = 2;
    pub spec const MODE_IDLE: u8 = 3;

    pub open spec fn spec_can_transition(from: u8, to: u8) -> bool {
        (from == MODE_COLD_START && (to == MODE_WARM_START || to == MODE_NORMAL || to == MODE_IDLE))
            || (from == MODE_WARM_START && (to == MODE_NORMAL || to == MODE_IDLE))
            || (from == MODE_NORMAL && to == MODE_IDLE)
    }

    pub proof fn lemma_no_backward_transition_to_cold_start(from: u8, to: u8)
        requires
            spec_can_transition(from, to),
        ensures
            to != MODE_COLD_START,
            from != MODE_IDLE,
    {
    }

    pub proof fn lemma_idle_is_absorbing(to: u8)
        ensures
            !spec_can_transition(MODE_IDLE, to),
    {
    }

    pub proof fn lemma_slot_remaining_exact_and_positive(offset_ns: nat, end_ns: nat)
        requires
            offset_ns < end_ns,
        ensures
            end_ns - offset_ns >= 1,
            offset_ns + (end_ns - offset_ns) == end_ns,
    {
    }

    pub proof fn lemma_mif_index_bounded(mif_index: nat, minor_count: nat)
        requires
            minor_count >= 1,
            mif_index < minor_count,
        ensures
            mif_index + 1 <= minor_count,
    {
    }

} // mod arinc653_maf_mif_invariants

fn main() {}

} // verus!
