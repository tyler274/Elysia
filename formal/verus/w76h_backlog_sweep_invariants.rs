//! Verus invariants for Wave 76H legacy backlog sweep (`DAB-1403`,
//! `DAB-308` OpenBSD `PT_OPENBSD_SYSCALLS` / `AtomicPinSyscallsGate`, and
//! `DAB-301` `memfd_secret(2)` global quota / `AtomicAsiEpoch`).

use vstd::prelude::*;

verus! {

pub const PT_OPENBSD_SYSCALLS: u32 = 0x65a3_dde6;
pub const OPENBSD_PIN_RECORD_SIZE: usize = 8;
pub const MAX_OPENBSD_PIN_RECORDS: usize = 64;
pub const PIN_GATE_ENABLED: u8 = 1;
pub const PIN_GATE_SEALED: u8 = 2;
pub const PIN_GATE_MAP_STACK: u8 = 4;
pub const USER_VA_MAX: u64 = 0x0000_8000_0000_0000;
pub const PAGE_SIZE_U64: u64 = 4096;
pub const MAX_MEMFD_SECRET_GLOBAL_PAGES: u32 = 65_536;
pub const MAX_ASI_EPOCH: u64 = 0x7FFF_FFFF_FFFF_FFFFu64;
pub const ASI_VIEW_REDUCED_BIT: u64 = 0x8000_0000_0000_0000u64;

pub open spec fn spec_openbsd_table_shape_ok(byte_len: usize) -> bool {
    byte_len > 0usize
        && (byte_len % OPENBSD_PIN_RECORD_SIZE) == 0usize
        && (byte_len / OPENBSD_PIN_RECORD_SIZE) <= MAX_OPENBSD_PIN_RECORDS
}

pub open spec fn spec_openbsd_record_va_ok(base_va: u64, offset: u32) -> bool {
    base_va > 0u64
        && base_va < USER_VA_MAX
        && (base_va as int) + (offset as int) < (USER_VA_MAX as int)
}

pub open spec fn spec_gate_set_bit(cur: u8, bit: u8) -> Option<u8> {
    if (cur & PIN_GATE_SEALED) != 0u8 {
        None
    } else {
        Some(cur | bit)
    }
}

pub open spec fn spec_quota_reserve(live: u32, pages: u32, limit: u32) -> Option<u32> {
    if (live as int) + (pages as int) <= (limit as int)
        && (live as int) + (pages as int) <= (u32::MAX as int)
    {
        Some((live + pages) as u32)
    } else {
        None
    }
}

pub open spec fn spec_quota_release(live: u32, pages: u32) -> Option<u32> {
    if pages <= live {
        Some((live - pages) as u32)
    } else {
        None
    }
}

pub open spec fn spec_pack_asi_epoch(reduced: bool, epoch: u64) -> u64 {
    if reduced {
        ASI_VIEW_REDUCED_BIT | epoch
    } else {
        epoch
    }
}

pub open spec fn spec_asi_advance(cur: u64, reduced: bool) -> Option<u64> {
    let epoch = cur & MAX_ASI_EPOCH;
    if epoch >= MAX_ASI_EPOCH {
        None
    } else {
        Some(spec_pack_asi_epoch(reduced, (epoch + 1u64) as u64))
    }
}

pub proof fn lemma_openbsd_rejects_empty_and_unaligned(byte_len: usize)
    ensures
        !spec_openbsd_table_shape_ok(0usize),
        (byte_len % OPENBSD_PIN_RECORD_SIZE) != 0usize ==> !spec_openbsd_table_shape_ok(byte_len),
{
}

pub proof fn lemma_openbsd_rejects_oversized(byte_len: usize)
    requires
        byte_len > OPENBSD_PIN_RECORD_SIZE * MAX_OPENBSD_PIN_RECORDS,
    ensures
        !spec_openbsd_table_shape_ok(byte_len),
{
}

pub proof fn lemma_openbsd_record_va_no_overflow(base_va: u64, offset: u32)
    requires
        spec_openbsd_record_va_ok(base_va, offset),
    ensures
        (base_va as int) + (offset as int) <= (u64::MAX as int),
        (base_va as int) + (offset as int) < (USER_VA_MAX as int),
{
}

pub proof fn lemma_gate_sealed_rejects_mutation(cur: u8, bit: u8)
    requires
        (cur & PIN_GATE_SEALED) != 0u8,
    ensures
        spec_gate_set_bit(cur, bit) is None,
{
}

pub proof fn lemma_gate_set_bit_monotonic(cur: u8, bit: u8)
    requires
        (cur & PIN_GATE_SEALED) == 0u8,
    ensures
        match spec_gate_set_bit(cur, bit) {
            Some(next) => (next & cur) == cur && (next & bit) == bit,
            None => false,
        },
{
    assert(((cur | bit) & cur) == cur) by (bit_vector);
    assert(((cur | bit) & bit) == bit) by (bit_vector);
}

pub proof fn lemma_gate_seal_is_absorbing(cur: u8)
    ensures
        ((cur | PIN_GATE_SEALED) & PIN_GATE_SEALED) != 0u8,
        spec_gate_set_bit(cur | PIN_GATE_SEALED, PIN_GATE_ENABLED) is None,
        spec_gate_set_bit(cur | PIN_GATE_SEALED, PIN_GATE_MAP_STACK) is None,
{
    assert(((cur | 2u8) & 2u8) == 2u8) by (bit_vector);
}

pub proof fn lemma_quota_reserve_stays_within_limit(live: u32, pages: u32, limit: u32)
    ensures
        match spec_quota_reserve(live, pages, limit) {
            Some(next) => next <= limit && (next as int) == (live as int) + (pages as int),
            None => (live as int) + (pages as int) > (limit as int)
                || (live as int) + (pages as int) > (u32::MAX as int),
        },
{
}

pub proof fn lemma_quota_reserve_rejects_overflow(live: u32, pages: u32, limit: u32)
    requires
        (live as int) + (pages as int) > (u32::MAX as int),
    ensures
        spec_quota_reserve(live, pages, limit) is None,
{
}

pub proof fn lemma_quota_release_rejects_underflow(live: u32, pages: u32)
    requires
        pages > live,
    ensures
        spec_quota_release(live, pages) is None,
{
}

pub proof fn lemma_quota_reserve_then_release_roundtrips(live: u32, pages: u32, limit: u32)
    requires
        spec_quota_reserve(live, pages, limit) is Some,
    ensures
        spec_quota_release(spec_quota_reserve(live, pages, limit).unwrap(), pages) == Some(live),
{
}

pub proof fn lemma_secret_page_count_ceil_bounds(bytes: u64)
    requires
        bytes > 0u64,
        bytes <= (u64::MAX - (PAGE_SIZE_U64 - 1u64)),
    ensures
        ((((bytes as int) + ((PAGE_SIZE_U64 - 1u64) as int)) / (PAGE_SIZE_U64 as int)) * (PAGE_SIZE_U64 as int)) >= (bytes as int),
{
}

pub proof fn lemma_asi_epoch_pack_roundtrip(reduced: bool, epoch: u64)
    requires
        epoch <= MAX_ASI_EPOCH,
    ensures
        (spec_pack_asi_epoch(reduced, epoch) & MAX_ASI_EPOCH) == epoch,
        ((spec_pack_asi_epoch(reduced, epoch) & ASI_VIEW_REDUCED_BIT) != 0u64) == reduced,
{
    if reduced {
        assert((((0x8000_0000_0000_0000u64 | epoch) & 0x7FFF_FFFF_FFFF_FFFFu64) == epoch))
            by (bit_vector)
            requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
        assert((((0x8000_0000_0000_0000u64 | epoch) & 0x8000_0000_0000_0000u64) != 0u64))
            by (bit_vector)
            requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
    } else {
        assert((epoch & 0x7FFF_FFFF_FFFF_FFFFu64) == epoch) by (bit_vector)
            requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
        assert((epoch & 0x8000_0000_0000_0000u64) == 0u64) by (bit_vector)
            requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
    }
}

pub proof fn lemma_asi_advance_strictly_monotonic(cur: u64, reduced: bool)
    requires
        (cur & MAX_ASI_EPOCH) < MAX_ASI_EPOCH,
    ensures
        match spec_asi_advance(cur, reduced) {
            Some(next) => (next & MAX_ASI_EPOCH) == (cur & MAX_ASI_EPOCH) + 1u64,
            None => false,
        },
{
    let next_ep = ((cur & MAX_ASI_EPOCH) + 1u64) as u64;
    lemma_asi_epoch_pack_roundtrip(reduced, next_ep);
}

pub proof fn lemma_asi_advance_rejects_max_epoch(cur: u64, reduced: bool)
    requires
        (cur & MAX_ASI_EPOCH) == MAX_ASI_EPOCH,
    ensures
        spec_asi_advance(cur, reduced) is None,
{
}

} // verus!

fn main() {}
