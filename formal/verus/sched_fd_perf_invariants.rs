//! Unbounded Verus formal invariants for Wave 66A (`DAB-1146`, `DAB-1037`):
//! - `FdTable` `used_bits` single-word masked free-slot selection (`trailing_ones`)
//! - `RtExecutor` `occupied_mask` / `ready_mask` subset invariant & `O(1)` free-slot
//!   selection soundness

use vstd::prelude::*;

verus! {

pub open spec fn bit_is_set(word: u64, bit: u64) -> bool {
    bit < 64 && ((word >> bit) & 1u64) != 0
}

pub open spec fn first_word_masked(word: u64, bit_offset: u64) -> u64 {
    word | sub(1u64 << bit_offset, 1u64)
}

pub proof fn lemma_first_word_mask_preserves_high_bits(word: u64, bit_offset: u64, bit: u64)
    requires
        bit_offset < 64,
        bit < 64,
    ensures
        bit < bit_offset ==> bit_is_set(first_word_masked(word, bit_offset), bit),
        bit >= bit_offset ==> (bit_is_set(first_word_masked(word, bit_offset), bit) == bit_is_set(word, bit)),
{
    assert((bit < bit_offset) ==> (((word | sub(1u64 << bit_offset, 1u64)) >> bit) & 1u64) != 0)
        by(bit_vector)
        requires bit_offset < 64, bit < 64;
    assert((bit >= bit_offset) ==> ((((word | sub(1u64 << bit_offset, 1u64)) >> bit) & 1u64) == ((word >> bit) & 1u64)))
        by(bit_vector)
        requires bit_offset < 64, bit < 64;
}

pub open spec fn valid_slab_mask(n: u64) -> u64 {
    if n == 64 { u64::MAX } else { sub(1u64 << n, 1u64) }
}

pub open spec fn latch_ready_subset(occupied: u64, ready: u64) -> bool {
    (ready & !occupied) == 0u64
}

pub proof fn lemma_spawn_preserves_ready_subset(occupied: u64, ready: u64, slot: u64)
    requires
        slot < 64,
        latch_ready_subset(occupied, ready),
    ensures
        latch_ready_subset(occupied | (1u64 << slot), ready | (1u64 << slot)),
{
    assert((((ready | (1u64 << slot)) & !(occupied | (1u64 << slot))) == 0u64))
        by(bit_vector)
        requires slot < 64, (ready & !occupied) == 0u64;
}

pub proof fn lemma_dispatch_clears_ready_preserves_subset(occupied: u64, ready: u64, slot: u64)
    requires
        slot < 64,
        latch_ready_subset(occupied, ready),
    ensures
        latch_ready_subset(occupied, ready & !(1u64 << slot)),
{
    assert((((ready & !(1u64 << slot)) & !occupied) == 0u64))
        by(bit_vector)
        requires slot < 64, (ready & !occupied) == 0u64;
}

pub proof fn lemma_complete_or_cancel_preserves_subset(occupied: u64, ready: u64, slot: u64)
    requires
        slot < 64,
        latch_ready_subset(occupied, ready),
    ensures
        latch_ready_subset(occupied & !(1u64 << slot), ready & !(1u64 << slot)),
{
    assert((((ready & !(1u64 << slot)) & !(occupied & !(1u64 << slot))) == 0u64))
        by(bit_vector)
        requires slot < 64, (ready & !occupied) == 0u64;
}

pub proof fn lemma_free_mask_selects_only_in_bounds_free_slot(occupied: u64, n: u64, bit: u64)
    requires
        n > 0 && n <= 64,
        bit < 64,
        bit_is_set((!occupied) & valid_slab_mask(n), bit),
    ensures
        bit < n,
        !bit_is_set(occupied, bit),
{
    assert((n < 64 && ((((!occupied) & sub(1u64 << n, 1u64)) >> bit) & 1u64) != 0) ==> (bit < n && ((occupied >> bit) & 1u64) == 0))
        by(bit_vector)
        requires n > 0 && n <= 64, bit < 64;
    assert((n == 64 && ((((!occupied) & u64::MAX) >> bit) & 1u64) != 0) ==> (bit < n && ((occupied >> bit) & 1u64) == 0))
        by(bit_vector)
        requires n > 0 && n <= 64, bit < 64;
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        bit_is_set(first_word_masked(0u64, 5u64), 4u64),
        !bit_is_set(first_word_masked(0u64, 5u64), 5u64),
        latch_ready_subset(0b1101u64, 0b0101u64),
        !latch_ready_subset(0b0100u64, 0b0101u64),
{
    assert((((0u64 | sub(1u64 << 5u64, 1u64)) >> 4u64) & 1u64) != 0) by(bit_vector);
    assert((((0u64 | sub(1u64 << 5u64, 1u64)) >> 5u64) & 1u64) == 0) by(bit_vector);
    assert((0b0101u64 & !0b1101u64) == 0u64) by(bit_vector);
    assert((0b0101u64 & !0b0100u64) != 0u64) by(bit_vector);
}

fn main() {}

} // verus!
