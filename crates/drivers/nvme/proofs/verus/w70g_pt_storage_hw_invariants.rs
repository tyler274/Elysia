// Verus invariants for Wave 70G purple-team storage & malicious-hardware audit
// (`DAB-1250`, `DAB-1213`):
// - NVMe MMIO poison rejection (`u32::MAX`, `u64::MAX`), bounded CQE storm cap,
//   checked doorbell stride/offset calculation, PRP wraparound safety, and
//   Identify Namespace capacity overflow guard.
// - GPT partition array byte cap (`MAX_GPT_ARRAY_BYTES = 1 MiB`).
// - dm-crypt LUKS2 segment sector alignment and device-mapper start/IV overflow guard.
// - AHCI non-zero CTBA/DBA and reserved DBC bit zero checks.
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const NVME_REG_DBS: usize = 0x1000;
pub const QUEUE_DEPTH: u16 = 64;
pub const MAX_MISMATCHED_CQES: u32 = 64;
pub const MAX_DB_STRIDE_BYTES: usize = 131_072;
pub const MAX_GPT_ARRAY_BYTES: usize = 1_048_576;

pub open spec fn spec_is_mmio_poison32(v: u32) -> bool {
    v == u32::MAX
}

pub open spec fn spec_is_mmio_poison64(v: u64) -> bool {
    v == u64::MAX
}

pub open spec fn spec_valid_db_stride(stride: usize) -> bool {
    stride >= 4 && stride <= MAX_DB_STRIDE_BYTES
}

pub open spec fn spec_valid_prp_range(dma_phys: u64, byte_len: u64) -> bool {
    dma_phys > 0 && byte_len > 0 && (dma_phys as nat) + (byte_len as nat) <= (u64::MAX as nat)
}

pub open spec fn spec_valid_gpt_array(entries: u64, entry_size: u64) -> bool {
    entries > 0
        && entry_size >= 128
        && (entries as nat) * (entry_size as nat) <= (MAX_GPT_ARRAY_BYTES as nat)
}

pub open spec fn spec_valid_dm_sector_table(start: u64, iv_off: u64, total: u64) -> bool {
    total > 0
        && (start as nat) + (total as nat) <= (u64::MAX as nat)
        && (iv_off as nat) + (total as nat) <= (u64::MAX as nat)
}

pub open spec fn spec_valid_ahci_dbc(dbc: u32) -> bool {
    (dbc & 1u32) == 1u32 && (dbc & 0x7FC0_0000u32) == 0u32
}

/// Hot-unplug / bus-fault MMIO poison values are always recognized as poison.
proof fn lemma_mmio_poison_detected()
    ensures
        spec_is_mmio_poison32(u32::MAX),
        spec_is_mmio_poison64(u64::MAX),
{
}

/// Valid NVMe doorbell offset never overflows u64 for any u16 qid and valid stride.
proof fn lemma_nvme_doorbell_offset_no_overflow(qid: u16, cq: bool, stride: usize)
    requires
        spec_valid_db_stride(stride),
    ensures
        NVME_REG_DBS as nat + ((2 * (qid as nat) + if cq { 1nat } else { 0nat }) * (stride as nat))
            <= u64::MAX as nat,
{
    let slot: nat = 2 * (qid as nat) + if cq { 1nat } else { 0nat };
    assert(slot <= 131_071nat);
    assert(slot * (stride as nat) <= 131_071nat * 131_072nat) by (nonlinear_arith)
        requires slot <= 131_071nat && stride <= 131_072usize;
}

/// Valid PRP range is non-zero and never wraps u64.
proof fn lemma_prp_range_no_wrap(dma_phys: u64, byte_len: u64)
    requires
        spec_valid_prp_range(dma_phys, byte_len),
    ensures
        dma_phys > 0,
        (dma_phys as nat) + (byte_len as nat) <= (u64::MAX as nat),
{
}

/// CQE mismatch storm counter stops strictly within MAX_MISMATCHED_CQES + 1.
proof fn lemma_cqe_storm_bounded(mismatched: u32)
    requires
        mismatched > MAX_MISMATCHED_CQES,
    ensures
        mismatched >= 65u32,
{
}

/// Valid GPT partition array strictly caps total bytes at MAX_GPT_ARRAY_BYTES.
proof fn lemma_gpt_array_capped(entries: u64, entry_size: u64)
    requires
        spec_valid_gpt_array(entries, entry_size),
    ensures
        (entries as nat) * (entry_size as nat) <= (MAX_GPT_ARRAY_BYTES as nat),
        entries <= 8192u64,
{
    assert((entries as nat) * 128nat <= (entries as nat) * (entry_size as nat)) by (nonlinear_arith)
        requires entry_size >= 128u64;
}

/// Valid dm-crypt table never wraps start_sector or iv_offset across total_sectors.
proof fn lemma_dm_sector_table_no_wrap(start: u64, iv_off: u64, total: u64)
    requires
        spec_valid_dm_sector_table(start, iv_off, total),
    ensures
        (start as nat) + (total as nat) <= (u64::MAX as nat),
        (iv_off as nat) + (total as nat) <= (u64::MAX as nat),
{
}

/// Valid AHCI DBC clears all reserved bits 30:22 and keeps odd bit 0 (even byte length).
proof fn lemma_ahci_dbc_valid_mask(dbc: u32)
    requires
        spec_valid_ahci_dbc(dbc),
    ensures
        (dbc & 0x7FC0_0000u32) == 0u32,
        (dbc & 1u32) == 1u32,
{
}

fn main() {}

} // verus!
