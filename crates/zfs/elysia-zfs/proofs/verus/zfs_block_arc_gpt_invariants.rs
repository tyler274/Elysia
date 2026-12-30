// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Unbounded Verus SMT proofs for DAB-804 (BlockArcCache adaptive replacement
// invariants, ghost-target bounds, write invalidation range soundness, and
// GPT ZFS partition discovery/bounds).
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod zfs_block_arc_gpt_model {
    use vstd::prelude::*;

    pub spec const BLOCK_ARC_PAGE_SIZE: nat = 4096;
    pub spec const BLOCK_ARC_DEFAULT_CAPACITY: nat = 1024;
    pub spec const BLOCK_ARC_MAX_CACHED_READ: nat = 128 * 1024;

    pub open spec fn adapt_p(p: nat, cap: nat, b1: nat, b2: nat, hit_b1: bool) -> nat {
        if cap == 0 {
            0
        } else {
            let cp: nat = if p > cap { cap } else { p };
            if hit_b1 {
                let d: nat = if b1 > 0 && b2 > b1 { b2 / b1 } else { 1 };
                if cp + d > cap { cap } else { cp + d }
            } else {
                let d: nat = if b2 > 0 && b1 > b2 { b1 / b2 } else { 1 };
                if d > cp { 0 } else { (cp - d) as nat }
            }
        }
    }

    /// Adaptive target `p` always stays within `[0, cap]` for every ghost-hit transition.
    pub proof fn lemma_adapt_p_bounded(p: nat, cap: nat, b1: nat, b2: nat, hit_b1: bool)
        ensures
            adapt_p(p, cap, b1, b2, hit_b1) <= cap,
    {
    }

    /// Non-vacuous witness: B1 hit grows `p`, B2 hit shrinks `p`.
    pub proof fn lemma_adapt_p_direction_witness()
        ensures
            adapt_p(10, 100, 2, 6, true) == 13,
            adapt_p(10, 100, 6, 2, false) == 7,
    {
    }

    pub open spec fn arc_resident_ok(t1: nat, t2: nat, cap: nat, p: nat, b1: nat, b2: nat) -> bool {
        t1 + t2 <= cap && p <= cap && b1 <= cap && b2 <= cap
    }

    /// Evicting one resident block into a trimmed ghost list preserves capacity invariants.
    pub proof fn lemma_arc_replace_preserves_cap(
        t1: nat,
        t2: nat,
        cap: nat,
        p: nat,
        b1: nat,
        b2: nat,
        evict_t1: bool,
    )
        requires
            arc_resident_ok(t1, t2, cap, p, b1, b2),
            t1 + t2 == cap,
            evict_t1 ==> t1 > 0,
            !evict_t1 ==> t2 > 0,
        ensures
            ({
                let nt1 = if evict_t1 { (t1 - 1) as nat } else { t1 };
                let nt2 = if evict_t1 { t2 } else { (t2 - 1) as nat };
                let nb1 = if evict_t1 { if b1 + 1 > cap { cap } else { b1 + 1 } } else { b1 };
                let nb2 = if evict_t1 { b2 } else { if b2 + 1 > cap { cap } else { b2 + 1 } };
                nt1 + nt2 < cap && arc_resident_ok(nt1, nt2, cap, p, nb1, nb2)
            }),
    {
    }

    /// Inclusive block invalidation covers every byte of `[offset, offset + len)`.
    pub proof fn lemma_invalidate_range_covers_all_bytes(offset: nat, len: nat, byte_pos: nat)
        requires
            len > 0,
            offset <= byte_pos,
            byte_pos < offset + len,
        ensures
            offset / BLOCK_ARC_PAGE_SIZE <= byte_pos / BLOCK_ARC_PAGE_SIZE,
            byte_pos / BLOCK_ARC_PAGE_SIZE <= ((offset + len - 1) as nat) / BLOCK_ARC_PAGE_SIZE,
    {
    }

    /// GPT partition relative-to-absolute LBA resolution stays strictly inside `[first, last]`.
    pub open spec fn gpt_io_in_bounds(first: nat, last: nat, rel: nat, sectors: nat) -> bool {
        first <= last && rel + sectors <= last - first + 1
    }

    pub proof fn lemma_gpt_partition_io_confined(first: nat, last: nat, rel: nat, sectors: nat)
        requires
            gpt_io_in_bounds(first, last, rel, sectors),
            sectors > 0,
        ensures
            first <= first + rel,
            first + rel + sectors - 1 <= last,
    {
    }

    /// Necessity counterexample: reading past partition end is rejected.
    pub proof fn lemma_gpt_partition_oob_denied()
        ensures
            !gpt_io_in_bounds(2048, 4095, 2047, 2),
            gpt_io_in_bounds(2048, 4095, 2047, 1),
    {
    }
}

} // verus!
