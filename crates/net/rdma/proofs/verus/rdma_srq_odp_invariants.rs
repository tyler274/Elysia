//! Unbounded Verus invariants for RDMA SRQ/XRC/Memory Windows/Atomics (`DAB-190`)
//! and On-Demand Paging (`DAB-180`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod rdma_srq_odp_invariants {
    use vstd::prelude::*;

    pub const SRQ_MAX_WR: u32 = 4096;
    pub const MW_TYPE_1: u8 = 1;
    pub const MW_TYPE_2: u8 = 2;
    pub const ODP_PAGE_SIZE: u64 = 4096;
    pub const ODP_MAX_FAULT_PAGES: u64 = 512;

    pub open spec fn pack_mw_spec(generation: u64, state: u64) -> u64 {
        (generation << 2u64) | (state & 3u64)
    }

    pub open spec fn pack_odp_seq_spec(seq: u64, active: u64) -> u64 {
        (seq << 16u64) | (active & 0xffffu64)
    }

    pub proof fn lemma_mw_rkey_pack_roundtrip_and_monotone(generation: u64, state: u64)
        requires
            generation < 0x3fff_ffff_ffff_ffffu64,
            state <= 2u64,
        ensures
            (pack_mw_spec(generation, state) >> 2u64) == generation,
            (pack_mw_spec(generation, state) & 3u64) == state,
            pack_mw_spec((generation + 1u64) as u64, state) > pack_mw_spec(generation, state),
    {
        assert(((generation << 2u64) | (state & 3u64)) >> 2u64 == generation)
            by (bit_vector)
            requires generation < 0x3fff_ffff_ffff_ffffu64, state <= 2u64;
        assert(((generation << 2u64) | (state & 3u64)) & 3u64 == state)
            by (bit_vector)
            requires generation < 0x3fff_ffff_ffff_ffffu64, state <= 2u64;
        let next_gen = (generation + 1u64) as u64;
        assert((((next_gen) << 2u64) | (state & 3u64))
            > ((generation << 2u64) | (state & 3u64)))
            by (bit_vector)
            requires
                generation < 0x3fff_ffff_ffff_ffffu64,
                next_gen == (generation + 1u64) as u64,
                state <= 2u64;
    }

    pub proof fn lemma_mw_subrange_contained(
        mr_base: u64,
        mr_len: u64,
        mw_addr: u64,
        mw_len: u64,
    )
        requires
            mr_len > 0,
            mw_len > 0,
            mr_base as int + mr_len as int <= u64::MAX as int,
            mw_addr as int + mw_len as int <= u64::MAX as int,
            mw_addr >= mr_base,
            mw_addr + mw_len <= mr_base + mr_len,
        ensures
            mw_len <= mr_len,
            mw_addr - mr_base <= mr_len - mw_len,
    {
        assert((mw_addr - mr_base) + mw_len <= mr_len);
    }

    pub proof fn lemma_atomic_align_and_masked_update(
        addr: u64,
        old: u64,
        swap: u64,
        swap_mask: u64,
    )
        requires
            (addr & 7u64) == 0u64,
        ensures
            addr % 8u64 == 0u64,
            (((old & !swap_mask) | (swap & swap_mask)) & !swap_mask) == (old & !swap_mask),
            (((old & !swap_mask) | (swap & swap_mask)) & swap_mask) == (swap & swap_mask),
    {
        assert(((addr & 7u64) == 0u64) ==> (addr % 8u64 == 0u64)) by (bit_vector);
        assert((((old & !swap_mask) | (swap & swap_mask)) & !swap_mask) == (old & !swap_mask))
            by (bit_vector);
        assert((((old & !swap_mask) | (swap & swap_mask)) & swap_mask) == (swap & swap_mask))
            by (bit_vector);
    }

    pub proof fn lemma_odp_seq_pack_and_begin_advances(seq: u64, active: u64)
        requires
            seq < 0x0000_ffff_ffff_ffffu64,
            active < 0xffffu64,
        ensures
            (pack_odp_seq_spec(seq, active) >> 16u64) == seq,
            (pack_odp_seq_spec(seq, active) & 0xffffu64) == active,
            (pack_odp_seq_spec((seq + 1u64) as u64, (active + 1u64) as u64) >> 16u64) != seq,
            (pack_odp_seq_spec((seq + 1u64) as u64, (active + 1u64) as u64) & 0xffffu64) >= 1u64,
    {
        let next_seq = (seq + 1u64) as u64;
        let next_active = (active + 1u64) as u64;
        assert(((seq << 16u64) | (active & 0xffffu64)) >> 16u64 == seq)
            by (bit_vector)
            requires seq < 0x0000_ffff_ffff_ffffu64, active < 0xffffu64;
        assert(((seq << 16u64) | (active & 0xffffu64)) & 0xffffu64 == active)
            by (bit_vector)
            requires seq < 0x0000_ffff_ffff_ffffu64, active < 0xffffu64;
        assert(((next_seq << 16u64) | (next_active & 0xffffu64)) >> 16u64 == next_seq)
            by (bit_vector)
            requires
                seq < 0x0000_ffff_ffff_ffffu64,
                active < 0xffffu64,
                next_seq == (seq + 1u64) as u64,
                next_active == (active + 1u64) as u64;
        assert(((next_seq << 16u64) | (next_active & 0xffffu64)) & 0xffffu64 == next_active)
            by (bit_vector)
            requires
                seq < 0x0000_ffff_ffff_ffffu64,
                active < 0xffffu64,
                next_seq == (seq + 1u64) as u64,
                next_active == (active + 1u64) as u64;
    }

    pub proof fn lemma_odp_trim_excludes_overlap_and_shrinks(
        a: nat,
        b: nat,
        inv_s: nat,
        inv_e: nat,
    )
        requires
            a < b,
            inv_s < inv_e,
        ensures
            ({
                let left_len: nat = if inv_e <= a || inv_s >= b {
                    (b - a) as nat
                } else if a < inv_s {
                    (inv_s - a) as nat
                } else {
                    0
                };
                let right_len: nat = if inv_e <= a || inv_s >= b {
                    0
                } else if inv_e < b {
                    (b - inv_e) as nat
                } else {
                    0
                };
                left_len + right_len <= b - a
                    && ((inv_s <= a && inv_e >= b) ==> left_len + right_len == 0)
                    && (left_len + right_len == b - a ==> (inv_e <= a || inv_s >= b))
            }),
    {
        if inv_e <= a || inv_s >= b {
        } else {
            let l: nat = if a < inv_s { (inv_s - a) as nat } else { 0 };
            let r: nat = if inv_e < b { (b - inv_e) as nat } else { 0 };
            assert(l + r < b - a);
        }
    }
}

fn main() {}

} // verus!
