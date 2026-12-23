//! Pure-safe `#![no_std]` zswap and MGLRU benchmark/chaos safety oracle
//! (`DAB-317`, `Refs DAB-540, DAB-759`).

pub mod chaos;
pub mod pool;
pub mod reclaim_slot;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use chaos::{ChaosVerdict, PressureSnapshot, evaluate_chaos};
pub use pool::{
    FolioTemp, MAX_ENTRY_OFFSET, MAX_POOL_ID, MglruEntry, OracleError, ReclaimCaller,
    can_free_after_writeback, can_writeback, check_no_cold_hot_inversion, pack_entry,
    unpack_offset, unpack_pool_id,
};
pub use reclaim_slot::{
    PIN_SECRET_RT, ReclaimTable, STATE_FREED, STATE_RESIDENT, STATE_WRITEBACK, STATE_WRITTEN,
};
