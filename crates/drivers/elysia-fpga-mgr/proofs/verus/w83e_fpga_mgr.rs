//! Standalone Verus invariants for `elysia-fpga-mgr` (Wave 83 Track 83E, DAB-1432).

use vstd::prelude::*;

verus! {

pub const FPGA_ENV_HEADER_LEN: usize = 176;
pub const FPGA_ENV_SIGNED_LEN: usize = 112;
pub const FPGA_MAX_BITSTREAM_BYTES: usize = 67108864;
pub const FPGA_MAX_PCR_INDEX: u32 = 23;
pub const FPGA_ENV_FLAGS_KNOWN_MASK: u16 = 1;
pub const PR_REGION_PAGE_SIZE: u64 = 4096;
pub const PR_POISON_ADDR_32: u64 = 0xFFFF_FFFF;
pub const PR_POISON_ADDR_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MAX_PR_REGIONS: usize = 8;

pub open spec fn valid_pr_iova(base_iova: u64, size: u64, domain_id: u32) -> bool {
    domain_id != 0
        && base_iova != 0
        && size != 0
        && base_iova != PR_POISON_ADDR_32
        && base_iova != PR_POISON_ADDR_64
        && (base_iova % PR_REGION_PAGE_SIZE) == 0
        && (size % PR_REGION_PAGE_SIZE) == 0
        && (base_iova as nat) + (size as nat) <= (u64::MAX as nat)
}

pub open spec fn ranges_overlap(a_base: u64, a_size: u64, b_base: u64, b_size: u64) -> bool {
    let a_end = (a_base as nat) + (a_size as nat);
    let b_end = (b_base as nat) + (b_size as nat);
    if a_end > (u64::MAX as nat) || b_end > (u64::MAX as nat) {
        true
    } else {
        (a_base as nat) < b_end && (b_base as nat) < a_end
    }
}

pub open spec fn anti_rollback_ok(floor_epoch: u64, candidate_epoch: u64) -> bool {
    candidate_epoch >= floor_epoch
}

pub open spec fn bridge_safe_for_program(decoupled: bool, iommu_quiesced: bool, iotlb_inv: bool, is_partial: bool) -> bool {
    decoupled && (!is_partial || (iommu_quiesced && iotlb_inv))
}

pub open spec fn can_enable_bridge(is_operating: bool, error_bit: bool, lock_bit: bool) -> bool {
    is_operating && !error_bit && !lock_bit
}

pub proof fn proof_envelope_header_layout()
    ensures
        FPGA_ENV_SIGNED_LEN + 64 == FPGA_ENV_HEADER_LEN,
        8 + 2 + 2 + 4 + 8 + 4 + 4 + 48 + 32 == FPGA_ENV_SIGNED_LEN,
{
}

pub proof fn proof_valid_pr_iova_no_overflow(base_iova: u64, size: u64, domain_id: u32)
    requires
        valid_pr_iova(base_iova, size, domain_id),
    ensures
        domain_id != 0,
        base_iova != 0,
        size != 0,
        base_iova != PR_POISON_ADDR_32,
        base_iova != PR_POISON_ADDR_64,
        (base_iova as nat) + (size as nat) <= (u64::MAX as nat),
{
}

pub proof fn proof_zero_domain_rejected(base_iova: u64, size: u64)
    ensures
        !valid_pr_iova(base_iova, size, 0),
{
}

pub proof fn proof_poison_addr_rejected(size: u64, domain_id: u32)
    ensures
        !valid_pr_iova(PR_POISON_ADDR_32, size, domain_id),
        !valid_pr_iova(PR_POISON_ADDR_64, size, domain_id),
{
}

pub proof fn proof_overlap_symmetric(a_base: u64, a_size: u64, b_base: u64, b_size: u64)
    ensures
        ranges_overlap(a_base, a_size, b_base, b_size) == ranges_overlap(b_base, b_size, a_base, a_size),
{
}

pub proof fn proof_overlap_reflexive_nonempty(base: u64, size: u64)
    requires
        size > 0,
    ensures
        ranges_overlap(base, size, base, size),
{
}

pub proof fn proof_disjoint_adjacent(base: u64, s1: u64, s2: u64)
    requires
        (base as nat) + (s1 as nat) + (s2 as nat) <= (u64::MAX as nat),
    ensures
        !ranges_overlap(base, s1, (base as nat + s1 as nat) as u64, s2),
{
}

pub proof fn proof_anti_rollback_transitive(e0: u64, e1: u64, e2: u64)
    requires
        anti_rollback_ok(e0, e1),
        anti_rollback_ok(e1, e2),
    ensures
        anti_rollback_ok(e0, e2),
{
}

pub proof fn proof_anti_rollback_rejects_stale(floor_epoch: u64, stale: u64)
    requires
        stale < floor_epoch,
    ensures
        !anti_rollback_ok(floor_epoch, stale),
{
}

pub proof fn proof_partial_reconfig_requires_decoupled_and_iommu(
    decoupled: bool,
    iommu_quiesced: bool,
    iotlb_inv: bool,
)
    requires
        bridge_safe_for_program(decoupled, iommu_quiesced, iotlb_inv, true),
    ensures
        decoupled,
        iommu_quiesced,
        iotlb_inv,
{
}

pub proof fn proof_error_or_lock_blocks_bridge_enable(is_operating: bool, error_bit: bool, lock_bit: bool)
    requires
        error_bit || lock_bit,
    ensures
        !can_enable_bridge(is_operating, error_bit, lock_bit),
{
}

pub proof fn proof_pcr_mask_bounded(pcr_index: u32)
    requires
        pcr_index <= FPGA_MAX_PCR_INDEX,
    ensures
        pcr_index < 32,
{
}

} // verus!

fn main() {}
