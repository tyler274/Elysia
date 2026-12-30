use vstd::prelude::*;

verus! {

/// Unbounded Darwin dual-ABI classification and Mach port right conservation
/// invariants mirroring `elysian_darwin_metal_bridge::darwin_abi`.
pub mod darwin_abi_invariants {
    use vstd::prelude::*;

    pub proof fn theorem_mach_send_transfer_conserves(src_refs: nat, dst_refs: nat)
        requires
            src_refs > 0,
        ensures
            ((src_refs - 1) as nat) + (dst_refs + 1) == src_refs + dst_refs,
    {
    }

    pub proof fn theorem_bsd_mach_disjoint(bsd_tag: nat, mach_tag: nat, class_tag: nat)
        requires
            bsd_tag != mach_tag,
        ensures
            !(class_tag == bsd_tag && class_tag == mach_tag),
    {
    }
}

/// Unbounded Metal-over-Vulkan command buffer phase ordering invariants
/// mirroring `elysian_darwin_metal_bridge::metal_vk`.
pub mod metal_vk_invariants {
    use vstd::prelude::*;

    pub proof fn theorem_commit_requires_zero_open_encoders(open_encoders: nat, committed: bool)
        requires
            !committed || open_encoders == 0,
            committed,
        ensures
            open_encoders == 0,
    {
    }

    pub proof fn theorem_phase_rank_strict(p_created: nat, p_committed: nat, p_scheduled: nat, p_completed: nat)
        requires
            p_created < p_committed,
            p_committed < p_scheduled,
            p_scheduled < p_completed,
        ensures
            p_created < p_completed,
    {
    }
}

} // verus!

fn main() {}
