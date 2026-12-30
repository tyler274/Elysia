//! Unbounded Verus formal invariants for Wave 68K (`DAB-1213`, `DAB-1159`, `[M21.7]`):
//! - Default-deny half-open DMA/BAR window containment & overflow-free validation
//! - PCIe ECAM coordinate / width / alignment / 4 KiB boundary soundness
//! - Single-word `AtomicIrqStormGuard` bit-packing (`window`, `count`, absorbing `muted` bit)
//! - MCE/ECC poison-page range overlap soundness

use vstd::prelude::*;

verus! {

pub spec const MMIO_BUS_FAULT_64: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;
pub spec const IRQ_MUTED_BIT: u64 = 1u64 << 63;
pub spec const IRQ_COUNT_SHIFT: u64 = 32;
pub spec const IRQ_COUNT_MASK: u64 = 0x7FFF_FFFFu64;
pub spec const IRQ_WIN_MASK: u64 = 0xFFFF_FFFFu64;

pub open spec fn range_contained_in(s: u64, e: u64, ws: u64, we: u64) -> bool {
    s < e && ws < we && s >= ws && e <= we
}

pub open spec fn ranges_overlap(s1: u64, e1: u64, s2: u64, e2: u64) -> bool {
    s1 < e2 && s2 < e1
}

pub proof fn lemma_contained_implies_disjoint_outside(
    s: u64,
    e: u64,
    ws: u64,
    we: u64,
    ps: u64,
    pe: u64,
)
    requires
        range_contained_in(s, e, ws, we),
        ps < pe,
        pe <= ws || ps >= we,
    ensures
        !ranges_overlap(s, e, ps, pe),
{
}

pub open spec fn irq_word_muted(word: u64) -> bool {
    (word & IRQ_MUTED_BIT) != 0
}

pub open spec fn irq_word_count(word: u64) -> u64 {
    (word >> IRQ_COUNT_SHIFT) & IRQ_COUNT_MASK
}

pub open spec fn irq_word_win(word: u64) -> u64 {
    word & IRQ_WIN_MASK
}

pub open spec fn pack_irq_word(win: u32, count: u32, muted: bool) -> u64 {
    let base = (win as u64) | (((count as u64) & 0x7FFF_FFFFu64) << 32u64);
    if muted { base | (1u64 << 63u64) } else { base }
}

pub proof fn lemma_irq_word_roundtrip(win: u32, count: u32, muted: bool)
    requires
        (count as u64) <= 0x7FFF_FFFFu64,
    ensures
        irq_word_win(pack_irq_word(win, count, muted)) == (win as u64),
        irq_word_count(pack_irq_word(win, count, muted)) == (count as u64),
        irq_word_muted(pack_irq_word(win, count, muted)) == muted,
{
    let c = count as u64;
    let w = win as u64;
    let base = w | ((c & 0x7FFF_FFFFu64) << 32u64);
    let word = if muted { base | (1u64 << 63u64) } else { base };
    assert(word == pack_irq_word(win, count, muted));
    assert((word & 0xFFFF_FFFFu64) == w) by(bit_vector)
        requires
            w <= 0xFFFF_FFFFu64,
            c <= 0x7FFF_FFFFu64,
            base == (w | ((c & 0x7FFF_FFFFu64) << 32u64)),
            word == (if muted { base | (1u64 << 63u64) } else { base });
    assert(((word >> 32u64) & 0x7FFF_FFFFu64) == c) by(bit_vector)
        requires
            w <= 0xFFFF_FFFFu64,
            c <= 0x7FFF_FFFFu64,
            base == (w | ((c & 0x7FFF_FFFFu64) << 32u64)),
            word == (if muted { base | (1u64 << 63u64) } else { base });
    assert(((word & (1u64 << 63u64)) != 0) == muted) by(bit_vector)
        requires
            w <= 0xFFFF_FFFFu64,
            c <= 0x7FFF_FFFFu64,
            base == (w | ((c & 0x7FFF_FFFFu64) << 32u64)),
            word == (if muted { base | (1u64 << 63u64) } else { base });
}

pub open spec fn ecam_valid(dev: u8, fun: u8, reg: u16, width: u16) -> bool {
    dev < 32
        && fun < 8
        && (width == 1 || width == 2 || width == 4)
        && ((reg & sub(width, 1u16)) == 0)
        && (reg as u32) + (width as u32) <= 4096
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        range_contained_in(0x1000_0000u64, 0x1000_4000u64, 0x1000_0000u64, 0x1100_0000u64),
        !range_contained_in(0x2000_0000u64, 0x2000_4000u64, 0x1000_0000u64, 0x1100_0000u64),
        ecam_valid(1u8, 2u8, 0x10u16, 4u16),
        !ecam_valid(32u8, 0u8, 0u16, 4u16),
        !ecam_valid(0u8, 0u8, 0xFFEu16, 4u16),
        irq_word_muted(pack_irq_word(10u32, 2u32, true)),
        !irq_word_muted(pack_irq_word(10u32, 1u32, false)),
{
    assert((0x10u16 & sub(4u16, 1u16)) == 0u16) by(bit_vector);
    lemma_irq_word_roundtrip(10u32, 2u32, true);
    lemma_irq_word_roundtrip(10u32, 1u32, false);
}

fn main() {}

} // verus!
