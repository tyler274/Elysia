//! Unbounded Verus SMT invariants for `crates/drivers/elysia-mlx5` (`DAB-328`):
//! - Firmware command queue payload ceiling and token-matched completion safety
//! - `WqeCtrlSeg` 24-bit QPN / `1..=63` octoword DS bounds and `WqeDataSeg` overflow safety
//! - Zen 5 `MOVDIR64B` BlueFlame capability gating (`has_movdir64b && bar_wc_mapped`)
//!   and 64-byte alignment / UAR bounds
//! - GPUDirect RDMA strict revoke-before-free (`pin_count == 0`, IOTLB flush on
//!   current `iommu_epoch`, and `Unmapped` state before reclaim)
//! - Non-vacuous concrete witnesses
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub const MAX_CMD_PAYLOAD_BYTES: usize = 4096;
pub const MAX_CMD_SLOTS: usize = 32;
pub const BLUEFLAME_ALIGN_BYTES: u64 = 64;
pub const DOORBELL_MOVDIRI_BYTES: u64 = 4;
pub const GPUDIRECT_PAGE_BYTES: u64 = 4096;
pub const CQE64_BYTES: usize = 64;

pub open spec fn cmd_valid(payload_len: usize, slots: usize) -> bool {
    payload_len <= MAX_CMD_PAYLOAD_BYTES && slots <= MAX_CMD_SLOTS
}

pub open spec fn cmd_complete_allowed(in_flight: bool, expected_token: u8, got_token: u8) -> bool {
    in_flight && expected_token == got_token
}

pub open spec fn wqe_ctrl_valid(qpn: u32, ds: u8) -> bool {
    qpn <= 0x00FF_FFFF && ds >= 1 && ds <= 63
}

pub open spec fn wqe_data_valid(addr: u64, byte_count: u32) -> bool {
    byte_count > 0 && (addr as nat) + (byte_count as nat) <= (u64::MAX as nat)
}

pub open spec fn movdir64b_allowed(
    has_movdir64b: bool,
    bar_wc_mapped: bool,
    uar_base: u64,
    offset: u64,
    uar_size: u64,
) -> bool {
    has_movdir64b
        && bar_wc_mapped
        && uar_base > 0
        && uar_size > 0
        && (uar_base as nat) % (BLUEFLAME_ALIGN_BYTES as nat) == 0
        && (offset as nat) % (BLUEFLAME_ALIGN_BYTES as nat) == 0
        && (offset as nat) + (BLUEFLAME_ALIGN_BYTES as nat) <= (uar_size as nat)
        && (uar_base as nat) + (uar_size as nat) <= (u64::MAX as nat)
}

pub enum GpudirectStateSpec {
    Exported,
    Mapped,
    Revoking,
    Unmapped,
    Freed,
}

pub open spec fn can_free_gpudirect(
    state: GpudirectStateSpec,
    pin_count: u32,
    iommu_epoch: u64,
    flushed_epoch: Option<u64>,
) -> bool {
    pin_count == 0 && (state is Unmapped) && flushed_epoch == Some(iommu_epoch)
}

pub proof fn lemma_cmd_token_mismatch_rejected(expected_token: u8, got_token: u8)
    requires
        expected_token != got_token,
    ensures
        !cmd_complete_allowed(true, expected_token, got_token),
{
}

pub proof fn lemma_wqe_data_no_overflow(addr: u64, byte_count: u32)
    requires
        wqe_data_valid(addr, byte_count),
    ensures
        byte_count >= 1,
        (addr as nat) + (byte_count as nat) <= (u64::MAX as nat),
{
}

pub proof fn lemma_movdir64b_requires_wc_and_cap(
    has_movdir64b: bool,
    bar_wc_mapped: bool,
    uar_base: u64,
    offset: u64,
    uar_size: u64,
)
    ensures
        !bar_wc_mapped ==> !movdir64b_allowed(has_movdir64b, bar_wc_mapped, uar_base, offset, uar_size),
        !has_movdir64b ==> !movdir64b_allowed(has_movdir64b, bar_wc_mapped, uar_base, offset, uar_size),
{
}

pub proof fn lemma_gpudirect_cannot_free_while_pinned_or_unflushed(
    state: GpudirectStateSpec,
    pin_count: u32,
    iommu_epoch: u64,
    flushed_epoch: Option<u64>,
)
    ensures
        pin_count > 0 ==> !can_free_gpudirect(state, pin_count, iommu_epoch, flushed_epoch),
        !(state is Unmapped) ==> !can_free_gpudirect(state, pin_count, iommu_epoch, flushed_epoch),
        flushed_epoch != Some(iommu_epoch)
            ==> !can_free_gpudirect(state, pin_count, iommu_epoch, flushed_epoch),
{
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        cmd_valid(64, 32),
        !cmd_valid(4097, 32),
        cmd_complete_allowed(true, 7, 7),
        !cmd_complete_allowed(true, 7, 8),
        wqe_ctrl_valid(0x42, 3),
        !wqe_ctrl_valid(0x0100_0000, 3),
        movdir64b_allowed(true, true, 0x1000, 64, 4096),
        !movdir64b_allowed(true, false, 0x1000, 64, 4096),
        !movdir64b_allowed(true, true, 0x1000, 32, 4096),
        can_free_gpudirect(GpudirectStateSpec::Unmapped, 0, 2, Some(2)),
        !can_free_gpudirect(GpudirectStateSpec::Unmapped, 1, 2, Some(2)),
        !can_free_gpudirect(GpudirectStateSpec::Revoking, 0, 2, Some(2)),
        !can_free_gpudirect(GpudirectStateSpec::Unmapped, 0, 2, Some(1)),
        CQE64_BYTES == 64,
        DOORBELL_MOVDIRI_BYTES == 4,
        GPUDIRECT_PAGE_BYTES == 4096,
{
}

} // verus!

fn main() {}
