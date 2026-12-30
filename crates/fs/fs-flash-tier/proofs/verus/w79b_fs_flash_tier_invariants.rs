// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Wave 79 Track 79B (Refs DAB-1398): Formal invariants for `crates/fs/fs-flash-tier`
// covering shared NVMe flash geometry, ARC-MGLRU cache/pressure conservation,
// fail-closed GPUDirect NVMe P2P planning, CoW epoch disjointness, and
// lock-free AtomicP2pEpochFence bit-packing disjointness.
//
// Standalone `fn main() {}` module: verify with `verus` (NO `--crate-type=lib`).

use vstd::prelude::*;

verus! {

pub const FLASH_ASHIFT_MIN: u8 = 9;
pub const FLASH_ASHIFT_FLOOR: u8 = 12;
pub const FLASH_ASHIFT_MAX: u8 = 16;
pub const MAX_NPWG_BLOCKS: u32 = 128;
pub const MGLRU_NUM_GENS: u8 = 4;
pub const P2P_PAGE_SIZE: u64 = 4096;
pub const FENCE_COMMITTING_BIT: u64 = 1u64 << 63;
pub const FENCE_DONE_BIT: u64 = 1u64 << 62;
pub const FENCE_PIN_MASK: u64 = !(FENCE_COMMITTING_BIT | FENCE_DONE_BIT);

pub open spec fn spec_clamp_auto_shift(pow2_shift: int) -> int {
    if pow2_shift < FLASH_ASHIFT_FLOOR as int {
        FLASH_ASHIFT_FLOOR as int
    } else if pow2_shift > FLASH_ASHIFT_MAX as int {
        FLASH_ASHIFT_MAX as int
    } else {
        pow2_shift
    }
}

pub open spec fn spec_valid_lbads(lbads: u8) -> bool {
    lbads >= FLASH_ASHIFT_MIN && lbads <= FLASH_ASHIFT_MAX
}

pub open spec fn spec_valid_stats(
    capacity: nat,
    p_target: nat,
    t1_len: nat,
    t2_len: nat,
    b1_len: nat,
    b2_len: nat,
    pinned: nat,
) -> bool {
    t1_len + t2_len <= capacity
        && b1_len + b2_len <= capacity
        && pinned <= t1_len + t2_len
        && p_target <= capacity
}

pub open spec fn spec_reclaimable(resident: nat, pinned: nat, floor_pages: nat) -> nat {
    let clean = if resident > pinned { (resident - pinned) as nat } else { 0 };
    let above_floor = if resident > floor_pages { (resident - floor_pages) as nat } else { 0 };
    if above_floor < clean { above_floor } else { clean }
}

pub open spec fn spec_extents_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool {
    a_start < b_end && b_start < a_end
}

pub open spec fn spec_cow_valid(
    src_epoch: u64,
    dst_epoch: u64,
    src_start: int,
    src_end: int,
    dst_start: int,
    dst_end: int,
) -> bool {
    dst_epoch > src_epoch && !spec_extents_overlap(src_start, src_end, dst_start, dst_end)
}

pub open spec fn spec_direct_p2p_allowed(
    iommu_isolated: bool,
    acs_verified: bool,
    inline_cksum: bool,
    gpu_cksum: bool,
    aligned: bool,
    compressed: bool,
    encrypted: bool,
    parity: bool,
    is_write: bool,
    snapshotted: bool,
) -> bool {
    iommu_isolated
        && acs_verified
        && (inline_cksum || gpu_cksum)
        && aligned
        && !compressed
        && !encrypted
        && !parity
        && !(is_write && snapshotted)
}

// 1. Auto-detected shift always lands in [12, 16].
proof fn lemma_auto_shift_in_floor_to_max(pow2_shift: int)
    ensures
        FLASH_ASHIFT_FLOOR as int <= spec_clamp_auto_shift(pow2_shift),
        spec_clamp_auto_shift(pow2_shift) <= FLASH_ASHIFT_MAX as int,
{
}

// 2. Auto-detected shift preserves legacy 512 B LBADS by lifting to 4 KiB floor.
proof fn lemma_legacy_512_lifts_to_4k_floor()
    ensures
        spec_clamp_auto_shift(9) == FLASH_ASHIFT_FLOOR as int,
        spec_clamp_auto_shift(12) == 12,
{
}

// 3. Valid LBADS exponent produces a strictly positive power-of-two byte size <= 65536.
proof fn lemma_lba_bytes_bounds(lbads: u8)
    requires
        spec_valid_lbads(lbads),
    ensures
        (1u64 << lbads) >= 512u64,
        (1u64 << lbads) <= 65536u64,
{
    assert((1u64 << lbads) >= 512u64 && (1u64 << lbads) <= 65536u64) by (bit_vector)
        requires lbads >= 9u8 && lbads <= 16u8;
}

// 4. LBA * granularity cannot overflow u64 for validated NPWG <= MAX_NPWG_BLOCKS.
proof fn lemma_granularity_no_overflow(lbads: u8, npwg: u32)
    requires
        spec_valid_lbads(lbads),
        npwg >= 1u32 && npwg <= MAX_NPWG_BLOCKS,
    ensures
        ((1u64 << lbads) as int) * (npwg as int) <= u64::MAX as int,
        ((1u64 << lbads) as int) * (npwg as int) <= 8_388_608,
{
    lemma_lba_bytes_bounds(lbads);
    let lba = (1u64 << lbads) as int;
    assert(lba * (npwg as int) <= 65536 * 128) by (nonlinear_arith)
        requires lba <= 65536 && npwg <= 128u32 && npwg >= 1u32;
}

// 5. Bytes <-> LBA round-trip is exact for aligned u32 LBA counts.
proof fn lemma_lba_bytes_roundtrip(lba: u32)
    ensures
        ((lba as int) * 4096) / 4096 == lba as int,
        ((lba as int) * 4096) % 4096 == 0,
        ((lba as int) * 4096) <= u64::MAX as int,
{
}

// 6. ARC-MGLRU admission preserves capacity and ghost bounds after eviction.
proof fn lemma_arc_mglru_evict_preserves_bounds(
    cap: nat,
    p_target: nat,
    t1: nat,
    t2: nat,
    b1: nat,
    b2: nat,
    pinned: nat,
    evict_t1: bool,
)
    requires
        cap > 0,
        spec_valid_stats(cap, p_target, t1, t2, b1, b2, pinned),
        t1 + t2 == cap,
        evict_t1 ==> t1 > 0,
        !evict_t1 ==> t2 > 0,
        pinned < cap,
        b1 + b2 < cap,
    ensures
        evict_t1 ==> spec_valid_stats(cap, p_target, (t1 - 1) as nat, t2, b1 + 1, b2, pinned),
        !evict_t1 ==> spec_valid_stats(cap, p_target, t1, (t2 - 1) as nat, b1, b2 + 1, pinned),
{
}

// 7. Reclaimable entries never exceed clean pages or breach the protected floor.
proof fn lemma_reclaimable_respects_floor_and_pins(resident: nat, pinned: nat, floor_pages: nat)
    requires
        pinned <= resident,
    ensures
        spec_reclaimable(resident, pinned, floor_pages) <= resident - pinned,
        resident - spec_reclaimable(resident, pinned, floor_pages) >= pinned,
        resident >= floor_pages ==> resident - spec_reclaimable(resident, pinned, floor_pages) >= floor_pages,
{
}

// 8. AtomicPressureBudget pack/unpack is an exact bijection on (resident, pinned).
proof fn lemma_pressure_budget_pack_unpack(resident: u32, pinned: u32)
    ensures
        ((((resident as u64) << 32) | (pinned as u64)) >> 32) as u32 == resident,
        (((resident as u64) << 32) | (pinned as u64)) as u32 == pinned,
{
    assert(((((resident as u64) << 32) | (pinned as u64)) >> 32) as u32 == resident) by (bit_vector);
    assert((((resident as u64) << 32) | (pinned as u64)) as u32 == pinned) by (bit_vector);
}

// 9. P2P pin-and-reserve transitions preserve pinned <= resident <= capacity.
proof fn lemma_pressure_budget_pin_monotone(cap: u32, res: u32, pin: u32, delta: u32)
    requires
        pin <= res && res <= cap,
        (pin as int) + (delta as int) <= res as int,
    ensures
        (pin as int) + (delta as int) <= cap as int,
        (res as int) - ((pin as int) + (delta as int)) >= 0,
{
}

// 10. Overlap predicate is symmetric.
proof fn lemma_overlap_symmetric(a_start: int, a_end: int, b_start: int, b_end: int)
    ensures
        spec_extents_overlap(a_start, a_end, b_start, b_end)
            == spec_extents_overlap(b_start, b_end, a_start, a_end),
{
}

// 11. Valid CoW replacement guarantees strictly greater epoch and disjoint ranges.
proof fn lemma_cow_implies_disjoint_and_newer_epoch(
    src_epoch: u64,
    dst_epoch: u64,
    src_start: int,
    src_end: int,
    dst_start: int,
    dst_end: int,
)
    requires
        spec_cow_valid(src_epoch, dst_epoch, src_start, src_end, dst_start, dst_end),
    ensures
        dst_epoch > src_epoch,
        !spec_extents_overlap(src_start, src_end, dst_start, dst_end),
{
}

// 12. Direct P2P is never permitted without both IOMMU and PCIe ACS isolation.
proof fn lemma_p2p_requires_isolation(
    iommu: bool,
    acs: bool,
    inline_ck: bool,
    gpu_ck: bool,
    aligned: bool,
    compressed: bool,
    encrypted: bool,
    parity: bool,
    is_write: bool,
    snapshotted: bool,
)
    requires
        !iommu || !acs,
    ensures
        !spec_direct_p2p_allowed(
            iommu, acs, inline_ck, gpu_ck, aligned, compressed, encrypted, parity, is_write, snapshotted
        ),
{
}

// 13. Writes to snapshotted extents always bounce off direct P2P.
proof fn lemma_p2p_write_to_snapshot_bounces(
    iommu: bool,
    acs: bool,
    inline_ck: bool,
    gpu_ck: bool,
    aligned: bool,
    compressed: bool,
    encrypted: bool,
    parity: bool,
)
    ensures
        !spec_direct_p2p_allowed(
            iommu, acs, inline_ck, gpu_ck, aligned, compressed, encrypted, parity, true, true
        ),
{
}

// 14. AtomicP2pEpochFence control bits and pin mask are pairwise disjoint.
proof fn lemma_fence_bit_layout_disjoint()
    ensures
        (FENCE_COMMITTING_BIT & FENCE_DONE_BIT) == 0u64,
        (FENCE_COMMITTING_BIT & FENCE_PIN_MASK) == 0u64,
        (FENCE_DONE_BIT & FENCE_PIN_MASK) == 0u64,
        (FENCE_COMMITTING_BIT | FENCE_DONE_BIT | FENCE_PIN_MASK) == u64::MAX,
{
    assert((FENCE_COMMITTING_BIT & FENCE_DONE_BIT) == 0u64) by (bit_vector);
    assert((FENCE_COMMITTING_BIT & FENCE_PIN_MASK) == 0u64) by (bit_vector);
    assert((FENCE_DONE_BIT & FENCE_PIN_MASK) == 0u64) by (bit_vector);
    assert((FENCE_COMMITTING_BIT | FENCE_DONE_BIT | FENCE_PIN_MASK) == u64::MAX) by (bit_vector);
}

// 15. Setting FENCE_COMMITTING_BIT preserves active pins and leaves FENCE_DONE_BIT unchanged.
proof fn lemma_fence_begin_commit_preserves_pins(raw: u64)
    ensures
        ((raw | FENCE_COMMITTING_BIT) & FENCE_PIN_MASK) == (raw & FENCE_PIN_MASK),
        ((raw | FENCE_COMMITTING_BIT) & FENCE_DONE_BIT) == (raw & FENCE_DONE_BIT),
        ((raw | FENCE_COMMITTING_BIT) & FENCE_COMMITTING_BIT) != 0u64,
{
    assert(((raw | FENCE_COMMITTING_BIT) & FENCE_PIN_MASK) == (raw & FENCE_PIN_MASK)) by (bit_vector);
    assert(((raw | FENCE_COMMITTING_BIT) & FENCE_DONE_BIT) == (raw & FENCE_DONE_BIT)) by (bit_vector);
    assert(((raw | FENCE_COMMITTING_BIT) & FENCE_COMMITTING_BIT) != 0u64) by (bit_vector);
}

// 16. MGLRU generation decrement stays bounded within [0, MGLRU_NUM_GENS - 1].
proof fn lemma_mglru_age_bounded(gen_id: u8)
    requires
        gen_id < MGLRU_NUM_GENS,
    ensures
        (if gen_id > 0 { (gen_id - 1) as int } else { 0 }) >= 0,
        (if gen_id > 0 { (gen_id - 1) as int } else { 0 }) < MGLRU_NUM_GENS as int,
{
}

} // verus!

fn main() {}
