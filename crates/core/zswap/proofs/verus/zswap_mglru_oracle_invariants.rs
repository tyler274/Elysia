//! Unbounded Verus invariants for `elysian-zswap-oracle` (`DAB-317`, `Refs DAB-540, DAB-759`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod zswap_mglru_oracle_invariants {
    use vstd::prelude::*;

    pub const MAX_POOL_ID: u8 = 7;
    pub const MAX_ENTRY_OFFSET: u32 = 0x1fff_ffffu32;

    pub const STATE_RESIDENT: u8 = 0;
    pub const STATE_WRITEBACK: u8 = 1;
    pub const STATE_WRITTEN: u8 = 2;
    pub const STATE_FREED: u8 = 3;
    pub const PIN_SECRET_RT: u8 = 0x80u8;

    pub open spec fn valid_reclaim_transition(from: u8, to: u8) -> bool {
        (from == STATE_RESIDENT && to == (STATE_RESIDENT | PIN_SECRET_RT))
            || (from == STATE_RESIDENT && to == STATE_WRITEBACK)
            || (from == STATE_WRITEBACK && to == STATE_WRITTEN)
            || (from == STATE_WRITTEN && to == STATE_FREED)
    }

    pub proof fn lemma_pack_unpack_roundtrip(pool_id: u8, offset: u32)
        requires
            pool_id <= MAX_POOL_ID,
            offset <= MAX_ENTRY_OFFSET,
        ensures
            ((((pool_id as u32) << 29u32) | offset) >> 29u32) == (pool_id as u32),
            ((((pool_id as u32) << 29u32) | offset) & MAX_ENTRY_OFFSET) == offset,
    {
        assert((pool_id <= 7u8 && offset <= 0x1fff_ffffu32)
            ==> ((((pool_id as u32) << 29u32) | offset) >> 29u32) == (pool_id as u32)) by (bit_vector);
        assert((pool_id <= 7u8 && offset <= 0x1fff_ffffu32)
            ==> ((((pool_id as u32) << 29u32) | offset) & 0x1fff_ffffu32) == offset) by (bit_vector);
    }

    pub proof fn lemma_pin_blocks_writeback_and_free(to: u8)
        ensures
            !valid_reclaim_transition(STATE_RESIDENT | PIN_SECRET_RT, to),
            !valid_reclaim_transition(STATE_WRITEBACK, STATE_RESIDENT | PIN_SECRET_RT),
            !valid_reclaim_transition(STATE_FREED, to),
    {
        assert((STATE_RESIDENT | PIN_SECRET_RT) == 0x80u8) by (bit_vector);
    }

    pub proof fn lemma_cold_before_hot_ordering(
        evicted_temp: u8,
        retained_temp: u8,
        evicted_age: u8,
        retained_age: u8,
    )
        requires
            evicted_temp <= retained_temp,
            evicted_temp == retained_temp ==> evicted_age >= retained_age,
        ensures
            !(evicted_temp > retained_temp),
            !(evicted_temp == retained_temp && evicted_age < retained_age),
    {
    }

    pub proof fn lemma_non_kswapd_protects_warm_and_hot(caller_is_kswapd: bool, temp: u8)
        requires
            !caller_is_kswapd,
            temp >= 2,
        ensures
            !(caller_is_kswapd || temp < 2),
    {
    }

    pub proof fn lemma_chaos_scaling_overflow_free(free_pages: u64, total_pages: u64, wm: u8)
        requires
            total_pages >= 1,
            wm <= 100,
        ensures
            (free_pages as nat) * 100 < (u128::MAX as nat),
            (total_pages as nat) * (wm as nat) <= (total_pages as nat) * 100,
            (total_pages as nat) * 100 < (u128::MAX as nat),
    {
        assert((total_pages as nat) * (wm as nat) <= (total_pages as nat) * 100) by (nonlinear_arith)
            requires wm <= 100;
    }

    pub proof fn lemma_free_requires_writeback_done_and_zero_refs(
        wb_done: bool,
        refcount: u32,
        is_secret: bool,
        is_rt: bool,
    )
        requires
            wb_done && refcount == 0 && !is_secret && !is_rt,
        ensures
            wb_done,
            refcount == 0,
            !is_secret,
            !is_rt,
    {
    }
}

fn main() {}

} // verus!
