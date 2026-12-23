//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use crate::oracle::chaos::{ChaosVerdict, PressureSnapshot, evaluate_chaos};
use crate::oracle::pool::{
    FolioTemp, MAX_ENTRY_OFFSET, MAX_POOL_ID, MglruEntry, ReclaimCaller, can_free_after_writeback,
    can_writeback, check_no_cold_hot_inversion, pack_entry, unpack_offset, unpack_pool_id,
};
use crate::oracle::reclaim_slot::{PIN_SECRET_RT, ReclaimTable, STATE_FREED, STATE_RESIDENT};

fn any_temp(sel: u8) -> FolioTemp {
    match sel % 4 {
        0 => FolioTemp::Frozen,
        1 => FolioTemp::Cold,
        2 => FolioTemp::Warm,
        _ => FolioTemp::Hot,
    }
}

fn any_caller(sel: u8) -> ReclaimCaller {
    match sel % 3 {
        0 => ReclaimCaller::Kswapd,
        1 => ReclaimCaller::DirectReclaim,
        _ => ReclaimCaller::MemcgLimit,
    }
}

#[kani::proof]
fn kani_pack_unpack_entry_roundtrip() {
    let pool_id: u8 = kani::any();
    let offset: u32 = kani::any();
    match pack_entry(pool_id, offset) {
        Ok(packed) => {
            assert!(pool_id <= MAX_POOL_ID);
            assert!(offset <= MAX_ENTRY_OFFSET);
            assert_eq!(unpack_pool_id(packed), pool_id);
            assert_eq!(unpack_offset(packed), offset);
        }
        Err(_) => {
            assert!(pool_id > MAX_POOL_ID || offset > MAX_ENTRY_OFFSET);
        }
    }
}

#[kani::proof]
fn kani_secret_and_rt_never_writeback_or_free() {
    let entry = MglruEntry {
        packed_id: kani::any(),
        gen_age: kani::any(),
        temp: any_temp(kani::any()),
        is_secret: kani::any(),
        is_rt_locked: kani::any(),
        in_writeback: kani::any(),
    };
    let caller = any_caller(kani::any());
    let wb_done: bool = kani::any();
    let refcount: u32 = kani::any();

    if entry.is_secret || entry.is_rt_locked {
        assert!(can_writeback(entry, caller).is_err());
        assert!(!can_free_after_writeback(entry, wb_done, refcount));
    }
    if can_writeback(entry, caller).is_ok() {
        assert!(!entry.in_writeback);
        assert!(entry.temp != FolioTemp::Hot);
        assert!(entry.temp != FolioTemp::Frozen);
        if caller != ReclaimCaller::Kswapd {
            assert!(entry.temp == FolioTemp::Cold);
        }
    }
}

#[kani::proof]
fn kani_no_cold_hot_inversion_check() {
    let e_age: u8 = kani::any();
    let r_age: u8 = kani::any();
    let e_temp = any_temp(kani::any());
    let r_temp = any_temp(kani::any());
    let ok = check_no_cold_hot_inversion(e_age, r_age, e_temp, r_temp);
    if ok {
        assert!((e_temp as u8) <= (r_temp as u8));
        if e_temp == r_temp {
            assert!(e_age >= r_age);
        }
    }
}

#[kani::proof]
fn kani_chaos_evaluator_fails_closed_on_leaks_and_overflow() {
    let snap = PressureSnapshot {
        total_pages: kani::any(),
        free_pages: kani::any(),
        zswap_pages: kani::any(),
        writeback_pending: kani::any(),
        oom_events: kani::any(),
        inversions: kani::any(),
        rt_swap_leaks: kani::any(),
        secret_swap_leaks: kani::any(),
        non_kswapd_hot_evictions: kani::any(),
    };
    let wm: u8 = kani::any();
    let v = evaluate_chaos(&snap, wm);
    if snap.rt_swap_leaks > 0 || snap.secret_swap_leaks > 0 {
        assert_eq!(v, ChaosVerdict::ViolationRtOrSecretSwap);
    } else if snap.inversions > 0 {
        assert_eq!(v, ChaosVerdict::ViolationInversion);
    } else if snap.non_kswapd_hot_evictions > 0 {
        assert_eq!(v, ChaosVerdict::ViolationNonKswapdHotEvict);
    } else if snap.total_pages == 0 || wm > 100 {
        assert_eq!(v, ChaosVerdict::ViolationOverflow);
    }
}

#[kani::proof]
fn kani_reclaim_table_mutual_exclusion_and_lifecycle() {
    let table: ReclaimTable<2> = ReclaimTable::new();
    let idx: usize = kani::any();
    let opt_out: bool = kani::any();
    if idx >= 2 {
        assert!(!table.opt_out_rt_or_secret(idx));
        assert!(!table.try_start_writeback(idx));
        return;
    }
    if opt_out {
        assert!(table.opt_out_rt_or_secret(idx));
        assert!(!table.try_start_writeback(idx));
        assert!(!table.try_free(idx));
        assert_eq!(table.raw(idx), Some(STATE_RESIDENT | PIN_SECRET_RT));
    } else {
        assert!(table.try_start_writeback(idx));
        assert!(!table.opt_out_rt_or_secret(idx));
        assert!(table.finish_writeback(idx));
        assert!(table.try_free(idx));
        assert!(!table.try_free(idx));
        assert_eq!(table.raw(idx), Some(STATE_FREED));
    }
}
