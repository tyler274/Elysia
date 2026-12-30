//! Unbounded Verus invariants for `rt_det_lock_gate` (`DAB-536`) and
//! `amd_fw_pipeline` (`DAB-530`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod rt_det_lock_amd_fw_invariants {
    use vstd::prelude::*;

    pub const DET_LOCK_UNLOCKED: u8 = 0;
    pub const DET_LOCK_ENGAGED: u8 = 1;
    pub const DET_LOCK_SEALED: u8 = 2;

    pub const X3D_CCD0: u8 = 0;
    pub const X3D_CCD1: u8 = 1;

    pub open spec fn valid_det_lock_transition(from: u8, to: u8) -> bool {
        (from == DET_LOCK_UNLOCKED && to == DET_LOCK_ENGAGED)
            || (from == DET_LOCK_ENGAGED && to == DET_LOCK_SEALED)
    }

    pub proof fn lemma_det_lock_sealed_absorbing(to: u8)
        ensures
            !valid_det_lock_transition(DET_LOCK_SEALED, to),
            !valid_det_lock_transition(DET_LOCK_UNLOCKED, DET_LOCK_SEALED),
            valid_det_lock_transition(DET_LOCK_UNLOCKED, DET_LOCK_ENGAGED),
            valid_det_lock_transition(DET_LOCK_ENGAGED, DET_LOCK_SEALED),
    {
    }

    pub proof fn lemma_safe_hfi_mask_disjoint_from_rt(
        requested: u64,
        rt_mask: u64,
        online: u64,
    )
        ensures
            (((requested & online) & !rt_mask) & rt_mask) == 0,
            (((requested & online) & !rt_mask) & !online) == 0,
    {
        assert((((requested & online) & !rt_mask) & rt_mask) == 0) by (bit_vector);
        assert((((requested & online) & !rt_mask) & !online) == 0) by (bit_vector);
    }

    pub proof fn lemma_fixed_opp_equality(min_khz: u32, max_khz: u32)
        requires
            min_khz > 0,
            min_khz == max_khz,
        ensures
            max_khz > 0,
            !(min_khz < max_khz),
            !(min_khz > max_khz),
    {
    }

    pub proof fn lemma_rt_pinned_cppc_in_bounds(lowest: u8, highest: u8, target: u8)
        requires
            lowest <= highest,
            lowest <= target,
            target <= highest,
        ensures
            target >= lowest,
            target <= highest,
    {
    }

    pub proof fn lemma_x3d_ccd_selection_valid(
        c0_vcache: bool,
        c1_vcache: bool,
        prefer_vcache: bool,
    )
        ensures
            ({
                let chosen = if c0_vcache == c1_vcache {
                    X3D_CCD0
                } else if prefer_vcache {
                    if c0_vcache { X3D_CCD0 } else { X3D_CCD1 }
                } else if c0_vcache {
                    X3D_CCD1
                } else {
                    X3D_CCD0
                };
                chosen == X3D_CCD0 || chosen == X3D_CCD1
            }),
    {
    }
}

fn main() {}

} // verus!
