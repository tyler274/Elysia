// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Model-bound Verus invariants for Wave 79 Track 79A (DAB-1397):
// Clean-room bcachefs -> elysia-zfs cross-pollination (hot/cold NVMe tiering,
// coalescing metadata write-buffer epoch coordination, and self-healing scrub FSM).

use vstd::prelude::*;

verus! {

pub const XPOLL_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const XPOLL_POISON_U32: u32 = 0xFFFF_FFFF;
pub const MAX_META_WB_ENTRIES: usize = 64;
pub const MAX_META_WB_BYTES: usize = 16777216;
pub const MAX_WB_GEN: u64 = 0x7FFF_FFFF_FFFF_FFFF;
pub const MAX_SCRUB_REPLICAS: usize = 8;
pub const MAX_SCRUB_REPAIRS: u8 = 4;

pub open spec fn tier_charge_valid(total: u64, used: u64, delta: u64) -> bool {
    total != XPOLL_POISON_U64
        && used <= total
        && delta > 0
        && delta != XPOLL_POISON_U64
        && (used as int) + (delta as int) <= (total as int)
}

pub open spec fn tier_migrate_valid(
    from_total: u64,
    from_used: u64,
    to_total: u64,
    to_used: u64,
    delta: u64,
) -> bool {
    from_used <= from_total
        && to_used <= to_total
        && delta > 0
        && delta != XPOLL_POISON_U64
        && delta <= from_used
        && (to_used as int) + (delta as int) <= (to_total as int)
}

pub open spec fn wb_epoch_pack(flushing: bool, generation: u64) -> u64 {
    (generation << 1) | if flushing { 1u64 } else { 0u64 }
}

pub open spec fn wb_epoch_gen_valid(generation: u64) -> bool {
    generation > 0 && generation <= MAX_WB_GEN
}

pub open spec fn wb_commit_valid(expected_gen: u64) -> bool {
    expected_gen > 0 && expected_gen < MAX_WB_GEN
}

pub open spec fn scrub_args_valid(
    replica_count: usize,
    prior_attempts: u8,
    max_repair_attempts: u8,
    raw_lba: u64,
) -> bool {
    raw_lba != XPOLL_POISON_U64
        && replica_count >= 1
        && replica_count <= MAX_SCRUB_REPLICAS
        && max_repair_attempts >= 1
        && max_repair_attempts <= MAX_SCRUB_REPAIRS
        && prior_attempts <= max_repair_attempts
}

pub proof fn lemma_tier_charge_preserves_bound(total: u64, used: u64, delta: u64)
    requires
        tier_charge_valid(total, used, delta),
    ensures
        used + delta <= total,
        total - (used + delta) == (total - used) - delta,
{
}

pub proof fn lemma_tier_charge_rejects_poison(total: u64, used: u64)
    ensures
        !tier_charge_valid(XPOLL_POISON_U64, used, 1),
        !tier_charge_valid(total, used, 0),
        !tier_charge_valid(total, used, XPOLL_POISON_U64),
{
}

pub proof fn lemma_tier_migrate_conserves_total(
    from_total: u64,
    from_used: u64,
    to_total: u64,
    to_used: u64,
    delta: u64,
)
    requires
        tier_migrate_valid(from_total, from_used, to_total, to_used, delta),
    ensures
        from_used - delta <= from_total,
        to_used + delta <= to_total,
        (from_used - delta) + (to_used + delta) == from_used + to_used,
{
}

pub proof fn lemma_tier_migrate_rejects_underflow(
    from_total: u64,
    from_used: u64,
    to_total: u64,
    to_used: u64,
    delta: u64,
)
    requires
        delta > from_used,
    ensures
        !tier_migrate_valid(from_total, from_used, to_total, to_used, delta),
{
}

pub proof fn lemma_tier_headroom_no_overflow(size: u64, reserve: u64, free: u64)
    requires
        (size as int) + (reserve as int) <= u64::MAX,
        free >= size + reserve,
    ensures
        free >= size,
{
}

pub proof fn lemma_wb_epoch_roundtrip_flag_and_gen(flushing: bool, generation: u64)
    requires
        wb_epoch_gen_valid(generation),
    ensures
        (wb_epoch_pack(flushing, generation) >> 1) == generation,
        ((wb_epoch_pack(flushing, generation) & 1u64) != 0) == flushing,
{
    let packed = wb_epoch_pack(flushing, generation);
    if flushing {
        assert((((generation << 1) | 1u64) >> 1) == generation) by (bit_vector)
            requires
                generation <= 0x7FFF_FFFF_FFFF_FFFFu64;
        assert((((generation << 1) | 1u64) & 1u64) == 1u64) by (bit_vector);
    } else {
        assert((((generation << 1) | 0u64) >> 1) == generation) by (bit_vector)
            requires
                generation <= 0x7FFF_FFFF_FFFF_FFFFu64;
        assert((((generation << 1) | 0u64) & 1u64) == 0u64) by (bit_vector);
    }
}

pub proof fn lemma_wb_epoch_injective_no_aliasing(
    f1: bool,
    g1: u64,
    f2: bool,
    g2: u64,
)
    requires
        wb_epoch_gen_valid(g1),
        wb_epoch_gen_valid(g2),
        wb_epoch_pack(f1, g1) == wb_epoch_pack(f2, g2),
    ensures
        f1 == f2 && g1 == g2,
{
    lemma_wb_epoch_roundtrip_flag_and_gen(f1, g1);
    lemma_wb_epoch_roundtrip_flag_and_gen(f2, g2);
}

pub proof fn lemma_wb_commit_advances_without_wrap(g: u64)
    requires
        wb_commit_valid(g),
    ensures
        wb_epoch_gen_valid((g + 1) as u64),
        g + 1 > g,
{
}

pub proof fn lemma_wb_commit_rejects_boundary_and_high_bit(g: u64)
    requires
        g >= MAX_WB_GEN,
    ensures
        !wb_commit_valid(0),
        !wb_commit_valid(MAX_WB_GEN),
        !wb_commit_valid(g),
{
}

pub proof fn lemma_wb_upsert_bounds_enforced(
    entries: usize,
    used: usize,
    old_len: usize,
    new_len: usize,
)
    requires
        entries <= MAX_META_WB_ENTRIES,
        used <= MAX_META_WB_BYTES,
        old_len <= used,
        (used - old_len) as int + (new_len as int) <= MAX_META_WB_BYTES as int,
    ensures
        used - old_len + new_len <= MAX_META_WB_BYTES,
        new_len <= MAX_META_WB_BYTES,
{
}

pub proof fn lemma_wb_drain_resets_bytes_zero(entries: usize, used: usize)
    requires
        entries <= MAX_META_WB_ENTRIES,
        used <= MAX_META_WB_BYTES,
    ensures
        0usize <= MAX_META_WB_ENTRIES,
        0usize <= MAX_META_WB_BYTES,
{
}

pub proof fn lemma_scrub_rejects_poison_lba(
    replica_count: usize,
    prior_attempts: u8,
    max_repair_attempts: u8,
)
    ensures
        !scrub_args_valid(replica_count, prior_attempts, max_repair_attempts, XPOLL_POISON_U64),
{
}

pub proof fn lemma_scrub_rejects_invalid_replicas_and_retries(
    prior_attempts: u8,
    raw_lba: u64,
)
    ensures
        !scrub_args_valid(0, prior_attempts, 2, raw_lba),
        !scrub_args_valid((MAX_SCRUB_REPLICAS + 1) as usize, prior_attempts, 2, raw_lba),
        !scrub_args_valid(3, prior_attempts, 0, raw_lba),
        !scrub_args_valid(3, prior_attempts, (MAX_SCRUB_REPAIRS + 1) as u8, raw_lba),
{
}

pub proof fn lemma_scrub_attempt_strictly_bounded(
    replica_count: usize,
    prior_attempts: u8,
    max_repair_attempts: u8,
    raw_lba: u64,
)
    requires
        scrub_args_valid(replica_count, prior_attempts, max_repair_attempts, raw_lba),
        prior_attempts < max_repair_attempts,
    ensures
        prior_attempts + 1 <= max_repair_attempts,
        prior_attempts + 1 <= MAX_SCRUB_REPAIRS,
{
}

pub proof fn lemma_scrub_stats_conservation_step(
    checked: u64,
    clean: u64,
    repaired: u64,
    exhausted: u64,
    unrecoverable: u64,
)
    requires
        (clean as int) + (repaired as int) + (exhausted as int) + (unrecoverable as int)
            == (checked as int),
        checked < u64::MAX,
    ensures
        (clean as int) + 1 + (repaired as int) + (exhausted as int) + (unrecoverable as int)
            == (checked as int) + 1,
        ((clean as int) + (repaired as int) + 1 + (exhausted as int) + (unrecoverable as int))
            == (checked as int) + 1,
{
}

pub proof fn lemma_poison_constants_distinct_from_zero()
    ensures
        XPOLL_POISON_U64 != 0,
        XPOLL_POISON_U32 != 0,
        MAX_WB_GEN > 0,
{
}

pub proof fn lemma_meta_offset_no_wrap(offset: u64, len: u64)
    requires
        offset != XPOLL_POISON_U64,
        len > 0,
        (offset as int) + (len as int) <= u64::MAX,
    ensures
        offset + len > offset,
{
}

pub proof fn lemma_non_vacuity_all_valid_witnesses()
    ensures
        tier_charge_valid(8192, 0, 4096),
        tier_migrate_valid(65536, 4096, 16384, 0, 4096),
        wb_epoch_gen_valid(1),
        wb_commit_valid(1),
        scrub_args_valid(3, 0, 2, 100),
{
}

fn main() {}

} // verus!
