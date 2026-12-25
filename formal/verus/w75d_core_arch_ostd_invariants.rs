//! Verus invariants for Wave 75D core `elysia-ostd`, `cpu`, `arch`, and
//! `riscv64` faulty/malicious hardware safeguards (`DAB-1356`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub const MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
pub const MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MAX_MMIO_POLL_ITERS: u32 = 1_000_000;
pub const ECAM_MAX_BYTES: u64 = 268_435_456;
pub const ACPI_MIN_HEADER_LEN: usize = 36;
pub const FDT_MAGIC: u32 = 0xD00D_FEED;
pub const FDT_MIN_HEADER_LEN: u32 = 40;
pub const FDT_MAX_TOTALSIZE: u32 = 67_108_864;
pub const MAX_IRQ_BURST: u32 = 1024;

pub open spec fn spec_bar_window_ok(base: u64, len: u64, bus_limit: u64) -> bool {
    base != 0u64
        && base != (MMIO_POISON_U32 as u64)
        && base != MMIO_POISON_U64
        && len != 0u64
        && bus_limit != 0u64
        && (base as int) + (len as int) <= (bus_limit as int)
}

pub open spec fn spec_poll_budget_ok(max_iters: u32) -> bool {
    max_iters > 0u32 && max_iters <= MAX_MMIO_POLL_ITERS
}

pub open spec fn spec_ecam_ok(base: u64, dev: u8, fun: u8, reg: u16, width: u16) -> bool {
    base != 0u64
        && base != (MMIO_POISON_U32 as u64)
        && base != MMIO_POISON_U64
        && dev < 32u8
        && fun < 8u8
        && (width == 1u16 || width == 2u16 || width == 4u16)
        && (reg & (sub(width, 1u16))) == 0u16
        && (reg as int) + (width as int) <= 4096int
}

pub open spec fn spec_acpi_header_ok(signature: u32, length: u32, buf_len: usize) -> bool {
    signature != 0u32
        && signature != MMIO_POISON_U32
        && (length as usize) >= ACPI_MIN_HEADER_LEN
        && (length as usize) <= buf_len
}

pub open spec fn spec_fdt_header_ok(
    magic: u32,
    totalsize: u32,
    off_struct: u32,
    size_struct: u32,
    off_strings: u32,
    size_strings: u32,
    buf_len: usize,
) -> bool {
    magic == FDT_MAGIC
        && totalsize >= FDT_MIN_HEADER_LEN
        && totalsize <= FDT_MAX_TOTALSIZE
        && (totalsize as usize) <= buf_len
        && off_struct >= FDT_MIN_HEADER_LEN
        && off_strings >= FDT_MIN_HEADER_LEN
        && (off_struct as int) + (size_struct as int) <= (totalsize as int)
        && (off_strings as int) + (size_strings as int) <= (totalsize as int)
        && (
            (off_struct as int) + (size_struct as int) <= (off_strings as int)
                || (off_strings as int) + (size_strings as int) <= (off_struct as int)
        )
}

pub open spec fn spec_iommu_dma_ok(
    dma_base: u64,
    dma_len: u64,
    max_pa: u64,
    prot_base: u64,
    prot_len: u64,
) -> bool {
    dma_base != 0u64
        && dma_base != (MMIO_POISON_U32 as u64)
        && dma_base != MMIO_POISON_U64
        && dma_len != 0u64
        && max_pa != 0u64
        && (dma_base as int) + (dma_len as int) <= (max_pa as int)
        && (
            prot_len == 0u64
                || (
                    (prot_base as int) + (prot_len as int) <= (MMIO_POISON_U64 as int)
                        && (
                            (dma_base as int) + (dma_len as int) <= (prot_base as int)
                                || (prot_base as int) + (prot_len as int) <= (dma_base as int)
                        )
                )
        )
}

pub open spec fn spec_pack_irq_window(win_tick: u32, count: u32) -> u64 {
    ((win_tick as u64) << 32u64) | (count as u64)
}

pub proof fn lemma_bar_rejects_null_and_poison(len: u64, bus_limit: u64)
    ensures
        !spec_bar_window_ok(0u64, len, bus_limit),
        !spec_bar_window_ok(MMIO_POISON_U32 as u64, len, bus_limit),
        !spec_bar_window_ok(MMIO_POISON_U64, len, bus_limit),
{
}

pub proof fn lemma_bar_end_bounded(base: u64, len: u64, bus_limit: u64)
    requires
        spec_bar_window_ok(base, len, bus_limit),
    ensures
        (base as int) + (len as int) <= (bus_limit as int),
{
}

pub proof fn lemma_poll_budget_rejects_zero_and_huge(max_iters: u32)
    ensures
        !spec_poll_budget_ok(0u32),
        max_iters > MAX_MMIO_POLL_ITERS ==> !spec_poll_budget_ok(max_iters),
{
}

pub proof fn lemma_ecam_rejects_poison_base(dev: u8, fun: u8, reg: u16, width: u16)
    ensures
        !spec_ecam_ok(0u64, dev, fun, reg, width),
        !spec_ecam_ok(MMIO_POISON_U32 as u64, dev, fun, reg, width),
        !spec_ecam_ok(MMIO_POISON_U64, dev, fun, reg, width),
{
}

pub proof fn lemma_ecam_rejects_invalid_bdf(base: u64, dev: u8, fun: u8, reg: u16, width: u16)
    ensures
        dev >= 32u8 ==> !spec_ecam_ok(base, dev, fun, reg, width),
        fun >= 8u8 ==> !spec_ecam_ok(base, dev, fun, reg, width),
{
}

pub proof fn lemma_ecam_rejects_bad_width(base: u64, dev: u8, fun: u8, reg: u16)
    ensures
        !spec_ecam_ok(base, dev, fun, reg, 0u16),
        !spec_ecam_ok(base, dev, fun, reg, 8u16),
{
}

pub proof fn lemma_acpi_rejects_poison_and_short(sig: u32, len: u32, buf_len: usize)
    ensures
        !spec_acpi_header_ok(0u32, len, buf_len),
        !spec_acpi_header_ok(MMIO_POISON_U32, len, buf_len),
        len < 36u32 ==> !spec_acpi_header_ok(sig, len, buf_len),
{
}

pub proof fn lemma_acpi_fits_buffer(sig: u32, len: u32, buf_len: usize)
    requires
        spec_acpi_header_ok(sig, len, buf_len),
    ensures
        (len as usize) <= buf_len,
{
}

pub proof fn lemma_fdt_rejects_bad_magic(
    magic: u32,
    totalsize: u32,
    off_struct: u32,
    size_struct: u32,
    off_strings: u32,
    size_strings: u32,
    buf_len: usize,
)
    requires
        magic != FDT_MAGIC,
    ensures
        !spec_fdt_header_ok(magic, totalsize, off_struct, size_struct, off_strings, size_strings, buf_len),
{
}

pub proof fn lemma_fdt_sections_disjoint(
    magic: u32,
    totalsize: u32,
    off_struct: u32,
    size_struct: u32,
    off_strings: u32,
    size_strings: u32,
    buf_len: usize,
)
    requires
        spec_fdt_header_ok(magic, totalsize, off_struct, size_struct, off_strings, size_strings, buf_len),
    ensures
        (off_struct as int) + (size_struct as int) <= (off_strings as int)
            || (off_strings as int) + (size_strings as int) <= (off_struct as int),
{
}

pub proof fn lemma_iommu_rejects_poison_and_zero(dma_len: u64, max_pa: u64, pb: u64, pl: u64)
    ensures
        !spec_iommu_dma_ok(0u64, dma_len, max_pa, pb, pl),
        !spec_iommu_dma_ok(MMIO_POISON_U32 as u64, dma_len, max_pa, pb, pl),
        !spec_iommu_dma_ok(MMIO_POISON_U64, dma_len, max_pa, pb, pl),
{
}

pub proof fn lemma_iommu_disjoint_from_protected(
    dma_base: u64,
    dma_len: u64,
    max_pa: u64,
    prot_base: u64,
    prot_len: u64,
)
    requires
        spec_iommu_dma_ok(dma_base, dma_len, max_pa, prot_base, prot_len),
        prot_len > 0u64,
    ensures
        (dma_base as int) + (dma_len as int) <= (prot_base as int)
            || (prot_base as int) + (prot_len as int) <= (dma_base as int),
{
}

pub proof fn lemma_irq_window_pack_roundtrip(win_tick: u32, count: u32)
    ensures
        (spec_pack_irq_window(win_tick, count) >> 32u64) == (win_tick as u64),
        (spec_pack_irq_window(win_tick, count) & 0xFFFF_FFFFu64) == (count as u64),
{
    assert((((win_tick as u64) << 32u64) | (count as u64)) >> 32u64 == (win_tick as u64))
        by (bit_vector);
    assert(((((win_tick as u64) << 32u64) | (count as u64)) & 0xFFFF_FFFFu64) == (count as u64))
        by (bit_vector);
}

pub proof fn lemma_irq_older_tick_does_not_reset(win_tick: u32, old_tick: u32)
    requires
        old_tick < win_tick,
        (win_tick - old_tick) <= 0x7FFF_FFFFu32,
    ensures
        ((old_tick.wrapping_sub(win_tick)) as i32) < 0i32,
{
    assert(((old_tick.wrapping_sub(win_tick)) as i32) < 0i32) by (bit_vector)
        requires old_tick < win_tick, (win_tick - old_tick) <= 0x7FFF_FFFFu32;
}

} // verus!

fn main() {}
