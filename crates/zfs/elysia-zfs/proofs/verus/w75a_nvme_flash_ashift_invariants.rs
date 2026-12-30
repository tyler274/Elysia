// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Unbounded Verus SMT proofs for Wave 75A (DAB-1353 / DAB-1213):
// NVMe flash-aware ashift auto-detection (lbads / NPWG, ashift=12 floor,
// ashift=16 cap), dynamic LBA sizing, overflow-safe range overlap, and
// multi-disk pool ashift selection.
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod w75a_nvme_flash_ashift_model {
    use vstd::prelude::*;

    pub spec const FLASH_ASHIFT_MIN: nat = 9;
    pub spec const FLASH_ASHIFT_FLOOR: nat = 12;
    pub spec const FLASH_ASHIFT_MAX: nat = 16;
    pub spec const DEFAULT_FLASH_ASHIFT: nat = 12;
    pub spec const NVME_LEGACY_LBADS: nat = 9;
    pub spec const NVME_NATIVE_4K_LBADS: nat = 12;

    pub open spec fn pow2(n: nat) -> nat
        decreases n,
    {
        if n == 0 {
            1
        } else {
            2 * pow2((n - 1) as nat)
        }
    }

    pub open spec fn valid_lbads(lbads: nat) -> bool {
        FLASH_ASHIFT_MIN <= lbads && lbads <= FLASH_ASHIFT_MAX
    }

    pub open spec fn valid_explicit_ashift(ashift: nat) -> bool {
        FLASH_ASHIFT_MIN <= ashift && ashift <= FLASH_ASHIFT_MAX
    }

    pub open spec fn eff_npwg(npwg_blocks: nat) -> nat {
        if npwg_blocks == 0 { 1 } else { npwg_blocks }
    }

    pub open spec fn preferred_write_bytes(lbads: nat, npwg_blocks: nat) -> nat {
        pow2(lbads) * eff_npwg(npwg_blocks)
    }

    pub open spec fn ashift_for_bytes_spec(bytes: nat) -> nat {
        if bytes <= pow2(12) {
            12
        } else if bytes <= pow2(13) {
            13
        } else if bytes <= pow2(14) {
            14
        } else if bytes <= pow2(15) {
            15
        } else {
            16
        }
    }

    pub open spec fn recommended_ashift_spec(lbads: nat, npwg_blocks: nat) -> nat {
        ashift_for_bytes_spec(preferred_write_bytes(lbads, npwg_blocks))
    }

    pub open spec fn max_nat(a: nat, b: nat) -> nat {
        if a >= b { a } else { b }
    }

    pub open spec fn ranges_overlap(
        lba_a: nat,
        len_bytes_a: nat,
        lba_b: nat,
        len_bytes_b: nat,
        lbads: nat,
    ) -> bool {
        let sec_a = len_bytes_a / pow2(lbads);
        let sec_b = len_bytes_b / pow2(lbads);
        lba_a < lba_b + sec_b && lba_b < lba_a + sec_a
    }

    pub open spec fn npwg_aligned(physical_lba: nat, len_bytes: nat, lbads: nat, npwg_blocks: nat) -> bool {
        let bs = pow2(lbads);
        let npwg = eff_npwg(npwg_blocks);
        len_bytes > 0
            && len_bytes % bs == 0
            && physical_lba % npwg == 0
            && (len_bytes / bs) % npwg == 0
    }

    /// 1. `pow2(n)` is always strictly positive.
    pub proof fn lemma_pow2_pos(n: nat)
        ensures
            pow2(n) >= 1,
        decreases n,
    {
        if n > 0 {
            lemma_pow2_pos((n - 1) as nat);
        }
    }

    /// 2. `pow2` is strictly monotone.
    pub proof fn lemma_pow2_monotone(a: nat, b: nat)
        requires
            a <= b,
        ensures
            pow2(a) <= pow2(b),
        decreases b - a,
    {
        if a < b {
            lemma_pow2_monotone(a, (b - 1) as nat);
            lemma_pow2_pos((b - 1) as nat);
        }
    }

    /// 3. Concrete block sizes match OpenZFS constants (512, 4096, 65536).
    pub proof fn lemma_pow2_anchor_values()
        ensures
            pow2(9) == 512,
            pow2(12) == 4096,
            pow2(13) == 8192,
            pow2(14) == 16384,
            pow2(15) == 32768,
            pow2(16) == 65536,
    {
        reveal_with_fuel(pow2, 17);
    }

    /// 4. `ashift_for_bytes_spec` always stays within `[FLASH_ASHIFT_FLOOR, FLASH_ASHIFT_MAX]`.
    pub proof fn lemma_ashift_floor_and_cap(bytes: nat)
        ensures
            FLASH_ASHIFT_FLOOR <= ashift_for_bytes_spec(bytes),
            ashift_for_bytes_spec(bytes) <= FLASH_ASHIFT_MAX,
    {
    }

    /// 5. For any preferred size <= 64 KiB, `2^ashift` covers `bytes` without under-sizing.
    pub proof fn lemma_ashift_covers_preferred_bytes(bytes: nat)
        requires
            bytes <= pow2(FLASH_ASHIFT_MAX),
        ensures
            bytes <= pow2(ashift_for_bytes_spec(bytes)),
    {
    }

    /// 6. `ashift_for_bytes_spec` is monotone in `bytes`.
    pub proof fn lemma_ashift_monotone_in_bytes(a: nat, b: nat)
        requires
            a <= b,
        ensures
            ashift_for_bytes_spec(a) <= ashift_for_bytes_spec(b),
    {
    }

    /// 7. `recommended_ashift_spec` enforces the flash floor of 12 and cap of 16.
    pub proof fn lemma_recommended_ashift_bounded(lbads: nat, npwg_blocks: nat)
        ensures
            FLASH_ASHIFT_FLOOR <= recommended_ashift_spec(lbads, npwg_blocks),
            recommended_ashift_spec(lbads, npwg_blocks) <= FLASH_ASHIFT_MAX,
    {
    }

    /// 8. Legacy 512 B drives with unspecified or 1-block NPWG always floor to ashift=12.
    pub proof fn lemma_legacy_512_floors_to_12()
        ensures
            recommended_ashift_spec(NVME_LEGACY_LBADS, 0) == FLASH_ASHIFT_FLOOR,
            recommended_ashift_spec(NVME_LEGACY_LBADS, 1) == FLASH_ASHIFT_FLOOR,
            recommended_ashift_spec(NVME_LEGACY_LBADS, 8) == FLASH_ASHIFT_FLOOR,
    {
        lemma_pow2_anchor_values();
    }

    /// 9. 4 KiB native drives with NPWG=4 (16 KiB) select ashift=14; NPWG=3 (12 KiB) rounds up to 14.
    pub proof fn lemma_4k_npwg_selection_witness()
        ensures
            recommended_ashift_spec(NVME_NATIVE_4K_LBADS, 0) == 12,
            recommended_ashift_spec(NVME_NATIVE_4K_LBADS, 1) == 12,
            recommended_ashift_spec(NVME_NATIVE_4K_LBADS, 3) == 14,
            recommended_ashift_spec(NVME_NATIVE_4K_LBADS, 4) == 14,
            recommended_ashift_spec(NVME_NATIVE_4K_LBADS, 8) == 15,
            recommended_ashift_spec(NVME_NATIVE_4K_LBADS, 64) == 16,
    {
        lemma_pow2_anchor_values();
    }

    /// 10. Multi-disk selection (`max_nat`) dominates every member and preserves bounds.
    pub proof fn lemma_pool_ashift_pair_dominates(a: nat, b: nat)
        requires
            FLASH_ASHIFT_FLOOR <= a && a <= FLASH_ASHIFT_MAX,
            FLASH_ASHIFT_FLOOR <= b && b <= FLASH_ASHIFT_MAX,
        ensures
            a <= max_nat(a, b),
            b <= max_nat(a, b),
            FLASH_ASHIFT_FLOOR <= max_nat(a, b),
            max_nat(a, b) <= FLASH_ASHIFT_MAX,
    {
    }

    /// 11. Exact LBA conversion round-trips cleanly for any valid `lbads`.
    pub proof fn lemma_lba_roundtrip(lbas: nat, lbads: nat)
        requires
            valid_lbads(lbads),
        ensures
            (lbas * pow2(lbads)) / pow2(lbads) == lbas,
    {
        lemma_pow2_pos(lbads);
        let bs = pow2(lbads);
        assert(bs > 0);
        assert((lbas * bs) / bs == lbas) by (nonlinear_arith)
            requires
                bs > 0;
    }

    /// 12. Aligned byte length converts back to the exact same byte count.
    pub proof fn lemma_aligned_bytes_roundtrip(bytes: nat, lbads: nat)
        requires
            valid_lbads(lbads),
            bytes % pow2(lbads) == 0,
        ensures
            (bytes / pow2(lbads)) * pow2(lbads) == bytes,
    {
        lemma_pow2_pos(lbads);
        let bs = pow2(lbads);
        assert((bytes / bs) * bs == bytes) by (nonlinear_arith)
            requires
                bs > 0,
                bytes % bs == 0;
    }

    /// 13. Non-overlapping dynamic-LBA ranges are symmetric.
    pub proof fn lemma_ranges_overlap_symmetric(
        lba_a: nat,
        len_bytes_a: nat,
        lba_b: nat,
        len_bytes_b: nat,
        lbads: nat,
    )
        ensures
            ranges_overlap(lba_a, len_bytes_a, lba_b, len_bytes_b, lbads)
                == ranges_overlap(lba_b, len_bytes_b, lba_a, len_bytes_a, lbads),
    {
    }

    /// 14. Placing a new CoW range immediately at `old_lba + old_sectors` never overlaps.
    pub proof fn lemma_adjacent_cow_range_disjoint(
        old_lba: nat,
        len_bytes_a: nat,
        len_bytes_b: nat,
        lbads: nat,
    )
        requires
            valid_lbads(lbads),
        ensures
            !ranges_overlap(
                old_lba,
                len_bytes_a,
                old_lba + (len_bytes_a / pow2(lbads)),
                len_bytes_b,
                lbads,
            ),
    {
    }

    /// 15. Any NPWG-aligned transfer is also aligned to the namespace logical block size.
    pub proof fn lemma_npwg_aligned_implies_lba_aligned(
        physical_lba: nat,
        len_bytes: nat,
        lbads: nat,
        npwg_blocks: nat,
    )
        requires
            npwg_aligned(physical_lba, len_bytes, lbads, npwg_blocks),
        ensures
            len_bytes > 0,
            len_bytes % pow2(lbads) == 0,
    {
    }

    /// 16. Invalid `lbads` outside `[9, 16]` are rejected; `ashift=9` explicit is accepted with floor flag.
    pub proof fn lemma_invalid_lbads_and_explicit_override_boundary()
        ensures
            !valid_lbads(8),
            !valid_lbads(17),
            valid_lbads(9),
            valid_lbads(16),
            valid_explicit_ashift(9) && 9 < FLASH_ASHIFT_FLOOR,
            !valid_explicit_ashift(8),
            !valid_explicit_ashift(17),
    {
    }
}

fn main() {}

} // verus!
