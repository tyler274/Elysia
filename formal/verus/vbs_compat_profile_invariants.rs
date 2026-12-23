use vstd::prelude::*;

verus! {

/// Unbounded VBS/HVCI profile and NPT `W^X` / VTL1 isolation invariants
/// mirroring `elysian_compat_vbs::vbs_profile`.
pub mod vbs_npt_invariants {
    use vstd::prelude::*;

    pub spec const PAGE_SIZE: nat = 4096;

    pub open spec fn valid_mapping(
        hvci: bool,
        vtl1_isolated: bool,
        is_vtl0: bool,
        vtl1_protected: bool,
        gpa_start: nat,
        len: nat,
        write: bool,
        execute: bool,
    ) -> bool {
        len > 0
            && gpa_start % PAGE_SIZE == 0
            && len % PAGE_SIZE == 0
            && gpa_start + len <= 0xFFFF_FFFF_FFFF_FFFFnat
            && (!hvci || !(write && execute))
            && (!(vtl1_isolated && is_vtl0 && vtl1_protected) || (!write && !execute))
    }

    /// Proves that any admitted mapping under HVCI + VTL1 isolation satisfies
    /// strict `W^X`, page alignment, overflow safety, and VTL0-to-VTL1 confinement.
    pub proof fn theorem_hvci_wx_and_vtl1_confinement(
        gpa_start: nat,
        len: nat,
        is_vtl0: bool,
        vtl1_protected: bool,
        write: bool,
        execute: bool,
    )
        requires
            valid_mapping(true, true, is_vtl0, vtl1_protected, gpa_start, len, write, execute),
        ensures
            !(write && execute),
            (is_vtl0 && vtl1_protected) ==> (!write && !execute),
            gpa_start + len > gpa_start,
            gpa_start + len <= 0xFFFF_FFFF_FFFF_FFFFnat,
            gpa_start % PAGE_SIZE == 0 && len % PAGE_SIZE == 0,
    {
    }

    /// Proves that locked profile transitions are strictly non-downgrading.
    pub proof fn theorem_locked_profile_monotonic(cur_rank: nat, next_rank: nat, locked: bool)
        requires
            !locked || next_rank >= cur_rank,
            locked,
        ensures
            next_rank >= cur_rank,
    {
    }

    /// Proves that IOMMU DMA confinement holds for any offset inside a valid DMA window.
    pub proof fn theorem_dma_confined_in_iommu_window(
        dma_start: nat,
        dma_len: nat,
        win_start: nat,
        win_len: nat,
        off: nat,
    )
        requires
            dma_len > 0 && win_len > 0,
            dma_start >= win_start,
            dma_start + dma_len <= win_start + win_len,
            win_start + win_len <= 0xFFFF_FFFF_FFFF_FFFFnat,
            off < dma_len,
        ensures
            dma_start + dma_len <= 0xFFFF_FFFF_FFFF_FFFFnat,
            win_start <= dma_start + off && dma_start + off < win_start + win_len,
    {
    }
}

/// Unbounded cross-OS/cross-arch compatibility policy invariants mirroring
/// `elysian_compat_vbs::binary_compat`.
pub mod compat_matrix_invariants {
    use vstd::prelude::*;

    pub open spec fn vbs_allowed(
        is_supported: bool,
        is_dbt: bool,
        allow_user_jit: bool,
        require_signed: bool,
        signed: bool,
    ) -> bool {
        is_supported
            && (!is_dbt || allow_user_jit)
            && (!require_signed || signed)
    }

    /// Proves that under `Strict` or `RtDeterministic` (`allow_user_jit = false`,
    /// `require_signed = true`), unsupported binaries, dynamic binary translation,
    /// and unsigned binaries are all fail-closed rejected.
    pub proof fn theorem_strict_compat_fail_closed(
        is_supported: bool,
        is_dbt: bool,
        signed: bool,
    )
        requires
            vbs_allowed(is_supported, is_dbt, false, true, signed),
        ensures
            is_supported,
            !is_dbt,
            signed,
    {
    }
}

} // verus!

fn main() {}
