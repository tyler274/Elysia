// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Clean-room `bcachefs -> elysia-zfs` cross-pollination module (`DAB-1397`):
//!
//! 1. **Hot/cold NVMe tiering** with hysteresis, metadata pinning preference,
//!    deterministic fallback, and checked capacity conservation.
//! 2. **Coalescing metadata write-buffer** keyed by `(objset_id, object_id, offset)`
//!    with exact byte conservation, canonical TXG drain order, and an ABA-free
//!    epoch-tagged `AtomicWriteBufferEpoch` (Loom DPOR verified).
//! 3. **Self-healing scrub repair FSM** classifying `Clean`, bounded
//!    `RepairFromReplica`, `RepairExhausted`, and `Unrecoverable` outcomes while
//!    rejecting all-ones hardware poison markers (`DAB-1213`).
//!
//! Zero `unsafe` code, `#![no_std]` + `alloc`, MIT OR Apache-2.0 clean-room design.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::sync_prim::{AtomicU64, Ordering};

/// All-ones 64-bit hardware/media poison sentinel (`DAB-1213`).
pub const XPOLL_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// All-ones 32-bit hardware/media poison sentinel (`DAB-1213`).
pub const XPOLL_POISON_U32: u32 = 0xFFFF_FFFF;

/// Maximum metadata write-buffer entries permitted in one batch.
pub const MAX_META_WB_ENTRIES: usize = 64;
/// Maximum aggregate payload bytes buffered in one metadata write-buffer (16 MiB).
pub const MAX_META_WB_BYTES: usize = 16 * 1024 * 1024;
/// Maximum valid 63-bit flush generation stored in [`AtomicWriteBufferEpoch`].
pub const MAX_WB_GEN: u64 = (1u64 << 63) - 1;
/// Maximum replica copies evaluated in one self-healing scrub decision.
pub const MAX_SCRUB_REPLICAS: usize = 8;
/// Hard ceiling on automatic scrub repair retries per block.
pub const MAX_SCRUB_REPAIRS: u8 = 4;

/// Errors returned by `bcachefs -> elysia-zfs` tiering, write-buffer, and scrub helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XpollError {
    /// Input carried an all-ones hardware/media poison sentinel (`DAB-1213`).
    HardwarePoison,
    /// Size, count, threshold, or replica geometry was invalid or zero.
    InvalidParam,
    /// Checked integer arithmetic overflowed.
    Overflow,
    /// No storage tier or write-buffer slot had sufficient headroom.
    NoSpace,
    /// Tier byte accounting conservation check failed.
    AccountingViolation,
}

/// Storage temperature tier ordered from fastest to coldest.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageTier {
    /// Low-latency NVMe tier (metadata, ZIL, and hot random blocks).
    HotNvme = 0,
    /// Active NVMe/flash tier (general warm data).
    WarmNvme = 1,
    /// Bulk/cold archive tier (sequential or aged data).
    ColdArchive = 2,
}

/// Thresholds and hysteresis parameters governing hot/cold tier placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierPolicy {
    /// Minimum access count required to promote a data block into [`StorageTier::HotNvme`].
    pub promote_hits: u32,
    /// Minimum TXG age without access before demoting a block to a colder tier.
    pub demote_age_txgs: u64,
    /// Minimum free headroom reserved on [`StorageTier::HotNvme`] (bytes).
    pub hot_reserve_bytes: u64,
    /// Minimum free headroom reserved on [`StorageTier::WarmNvme`] (bytes).
    pub warm_reserve_bytes: u64,
}

impl TierPolicy {
    /// Default balanced workstation NVMe tiering policy.
    pub const DEFAULT: Self = Self {
        promote_hits: 4,
        demote_age_txgs: 64,
        hot_reserve_bytes: 0,
        warm_reserve_bytes: 0,
    };

    /// Validates that policy thresholds contain no poison or inverted values.
    #[inline]
    pub const fn validate(self) -> Result<(), XpollError> {
        if self.promote_hits == 0 || self.promote_hits == XPOLL_POISON_U32 {
            return Err(XpollError::InvalidParam);
        }
        if self.demote_age_txgs == 0 || self.demote_age_txgs == XPOLL_POISON_U64 {
            return Err(XpollError::InvalidParam);
        }
        if self.hot_reserve_bytes == XPOLL_POISON_U64 || self.warm_reserve_bytes == XPOLL_POISON_U64
        {
            return Err(XpollError::HardwarePoison);
        }
        Ok(())
    }
}

/// Per-tier capacity and live byte usage snapshot with exact conservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierCapacity {
    /// Total capacity of each tier (`[HotNvme, WarmNvme, ColdArchive]`).
    pub total: [u64; 3],
    /// Currently used bytes on each tier (`used[i] <= total[i]`).
    pub used: [u64; 3],
}

impl TierCapacity {
    /// Creates a new empty capacity ledger after validating no poison values.
    pub const fn new(total: [u64; 3]) -> Result<Self, XpollError> {
        if total[0] == XPOLL_POISON_U64
            || total[1] == XPOLL_POISON_U64
            || total[2] == XPOLL_POISON_U64
        {
            return Err(XpollError::HardwarePoison);
        }
        Ok(Self {
            total,
            used: [0, 0, 0],
        })
    }

    /// Returns remaining free bytes for `tier`, checking conservation.
    pub const fn free_bytes(self, tier: StorageTier) -> Result<u64, XpollError> {
        let idx = tier as usize;
        if self.used[idx] > self.total[idx] {
            return Err(XpollError::AccountingViolation);
        }
        Ok(self.total[idx] - self.used[idx])
    }

    /// Reserves `bytes` on `tier`, failing closed if insufficient space or overflow.
    pub fn charge(&mut self, tier: StorageTier, bytes: u64) -> Result<(), XpollError> {
        if bytes == 0 || bytes == XPOLL_POISON_U64 {
            return Err(XpollError::InvalidParam);
        }
        let idx = tier as usize;
        let next = self.used[idx]
            .checked_add(bytes)
            .ok_or(XpollError::Overflow)?;
        if next > self.total[idx] {
            return Err(XpollError::NoSpace);
        }
        self.used[idx] = next;
        Ok(())
    }

    /// Releases `bytes` from `tier`, failing closed on underflow.
    pub fn uncharge(&mut self, tier: StorageTier, bytes: u64) -> Result<(), XpollError> {
        if bytes == 0 || bytes == XPOLL_POISON_U64 {
            return Err(XpollError::InvalidParam);
        }
        let idx = tier as usize;
        let next = self.used[idx]
            .checked_sub(bytes)
            .ok_or(XpollError::AccountingViolation)?;
        self.used[idx] = next;
        Ok(())
    }

    /// Moves `bytes` atomically (checked) from `from` tier to `to` tier.
    pub fn migrate(
        &mut self,
        from: StorageTier,
        to: StorageTier,
        bytes: u64,
    ) -> Result<(), XpollError> {
        if from == to {
            if bytes == 0 || bytes == XPOLL_POISON_U64 {
                return Err(XpollError::InvalidParam);
            }
            if self.used[from as usize] < bytes {
                return Err(XpollError::AccountingViolation);
            }
            return Ok(());
        }
        let next_from = self.used[from as usize]
            .checked_sub(bytes)
            .ok_or(XpollError::AccountingViolation)?;
        if bytes == 0 || bytes == XPOLL_POISON_U64 {
            return Err(XpollError::InvalidParam);
        }
        let next_to = self.used[to as usize]
            .checked_add(bytes)
            .ok_or(XpollError::Overflow)?;
        if next_to > self.total[to as usize] {
            return Err(XpollError::NoSpace);
        }
        self.used[from as usize] = next_from;
        self.used[to as usize] = next_to;
        Ok(())
    }
}

/// Attributes describing one candidate block placement or migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierHint {
    /// Block byte size (non-zero, non-poison).
    pub size_bytes: u64,
    /// `true` for metadata or ZIL intent blocks (prefer [`StorageTier::HotNvme`]).
    pub is_metadata: bool,
    /// Observed access hit count over the current sampling window.
    pub access_count: u32,
    /// TXG age since last access.
    pub age_txgs: u64,
}

/// Selects the target [`StorageTier`] with hysteresis and deterministic capacity
/// fallback (`HotNvme -> WarmNvme -> ColdArchive`).
pub fn classify_and_place_tier(
    hint: TierHint,
    policy: TierPolicy,
    caps: TierCapacity,
) -> Result<StorageTier, XpollError> {
    policy.validate()?;
    if hint.size_bytes == 0 {
        return Err(XpollError::InvalidParam);
    }
    if hint.size_bytes == XPOLL_POISON_U64
        || hint.age_txgs == XPOLL_POISON_U64
        || hint.access_count == XPOLL_POISON_U32
    {
        return Err(XpollError::HardwarePoison);
    }

    let preferred = if hint.is_metadata || hint.access_count >= policy.promote_hits {
        StorageTier::HotNvme
    } else if hint.age_txgs >= policy.demote_age_txgs {
        StorageTier::ColdArchive
    } else {
        StorageTier::WarmNvme
    };

    let hot_free = caps.free_bytes(StorageTier::HotNvme)?;
    let warm_free = caps.free_bytes(StorageTier::WarmNvme)?;
    let cold_free = caps.free_bytes(StorageTier::ColdArchive)?;

    let hot_need = hint
        .size_bytes
        .checked_add(policy.hot_reserve_bytes)
        .ok_or(XpollError::Overflow)?;
    let warm_need = hint
        .size_bytes
        .checked_add(policy.warm_reserve_bytes)
        .ok_or(XpollError::Overflow)?;

    let order = match preferred {
        StorageTier::HotNvme => [
            StorageTier::HotNvme,
            StorageTier::WarmNvme,
            StorageTier::ColdArchive,
        ],
        StorageTier::WarmNvme => [
            StorageTier::WarmNvme,
            StorageTier::ColdArchive,
            StorageTier::HotNvme,
        ],
        StorageTier::ColdArchive => [
            StorageTier::ColdArchive,
            StorageTier::WarmNvme,
            StorageTier::HotNvme,
        ],
    };

    for tier in order {
        let fits = match tier {
            StorageTier::HotNvme => {
                if hint.is_metadata {
                    hot_free >= hint.size_bytes
                } else {
                    hot_free >= hot_need
                }
            }
            StorageTier::WarmNvme => {
                if hint.is_metadata {
                    warm_free >= hint.size_bytes
                } else {
                    warm_free >= warm_need
                }
            }
            StorageTier::ColdArchive => cold_free >= hint.size_bytes,
        };
        if fits {
            return Ok(tier);
        }
    }
    Err(XpollError::NoSpace)
}

/// Canonical key identifying one dirty metadata record in [`CoalescingMetaBuffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MetaWriteKey {
    /// Owning dataset/objset ID.
    pub objset_id: u64,
    /// Owning object/dnode ID.
    pub object_id: u64,
    /// Byte offset inside the object.
    pub offset: u64,
}

impl MetaWriteKey {
    /// Validates that key components do not hold hardware poison markers.
    #[inline]
    pub const fn validate(self) -> Result<(), XpollError> {
        if self.objset_id == XPOLL_POISON_U64
            || self.object_id == XPOLL_POISON_U64
            || self.offset == XPOLL_POISON_U64
        {
            return Err(XpollError::HardwarePoison);
        }
        Ok(())
    }
}

/// Outcome of inserting or coalescing one dirty metadata write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoalesceOutcome {
    /// Inserted as a new dirty slot.
    Inserted,
    /// Replaced an existing dirty entry for the same [`MetaWriteKey`].
    Coalesced,
}

/// Stored metadata write entry awaiting TXG flush.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaWriteEntry {
    /// Target metadata key.
    pub key: MetaWriteKey,
    /// Monotonic write sequence stamped at insert/coalesce time.
    pub seq: u64,
    /// Latest dirty payload bytes.
    pub payload: Vec<u8>,
}

/// Bounded write-coalescing metadata buffer inspired by `bcachefs` journal write buffers.
#[derive(Clone, Debug)]
pub struct CoalescingMetaBuffer {
    max_entries: usize,
    max_bytes: usize,
    bytes_used: usize,
    next_seq: u64,
    entries: BTreeMap<MetaWriteKey, MetaWriteEntry>,
}

impl CoalescingMetaBuffer {
    /// Creates an empty write-coalescing buffer bounded by `max_entries` and `max_bytes`.
    pub const fn new(max_entries: usize, max_bytes: usize) -> Result<Self, XpollError> {
        if max_entries == 0
            || max_entries > MAX_META_WB_ENTRIES
            || max_bytes == 0
            || max_bytes > MAX_META_WB_BYTES
        {
            return Err(XpollError::InvalidParam);
        }
        Ok(Self {
            max_entries,
            max_bytes,
            bytes_used: 0,
            next_seq: 1,
            entries: BTreeMap::new(),
        })
    }

    /// Number of distinct dirty keys currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero dirty entries are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Exact sum of buffered payload bytes across all dirty keys.
    #[must_use]
    pub const fn bytes_used(&self) -> usize {
        self.bytes_used
    }

    /// Inserts or coalesces `payload` under `key`, preserving strict byte/entry caps.
    pub fn upsert(
        &mut self,
        key: MetaWriteKey,
        payload: Vec<u8>,
    ) -> Result<CoalesceOutcome, XpollError> {
        key.validate()?;
        if payload.is_empty() {
            return Err(XpollError::InvalidParam);
        }
        let plen = payload.len();
        if plen > self.max_bytes {
            return Err(XpollError::NoSpace);
        }
        if key.offset.checked_add(plen as u64).is_none() {
            return Err(XpollError::Overflow);
        }
        let seq = self.next_seq;
        let next_seq = seq.checked_add(1).ok_or(XpollError::Overflow)?;

        if let Some(existing) = self.entries.get_mut(&key) {
            let old_len = existing.payload.len();
            let base = self
                .bytes_used
                .checked_sub(old_len)
                .ok_or(XpollError::AccountingViolation)?;
            let new_used = base.checked_add(plen).ok_or(XpollError::Overflow)?;
            if new_used > self.max_bytes {
                return Err(XpollError::NoSpace);
            }
            existing.payload = payload;
            existing.seq = seq;
            self.bytes_used = new_used;
            self.next_seq = next_seq;
            Ok(CoalesceOutcome::Coalesced)
        } else {
            if self.entries.len() >= self.max_entries {
                return Err(XpollError::NoSpace);
            }
            let new_used = self
                .bytes_used
                .checked_add(plen)
                .ok_or(XpollError::Overflow)?;
            if new_used > self.max_bytes {
                return Err(XpollError::NoSpace);
            }
            self.entries
                .insert(key, MetaWriteEntry { key, seq, payload });
            self.bytes_used = new_used;
            self.next_seq = next_seq;
            Ok(CoalesceOutcome::Inserted)
        }
    }

    /// Drains all buffered entries in canonical `(objset_id, object_id, offset)` ascending order.
    pub fn drain_sorted(&mut self) -> Vec<MetaWriteEntry> {
        let map = core::mem::take(&mut self.entries);
        self.bytes_used = 0;
        map.into_values().collect()
    }
}

const WB_FLAG_FLUSHING: u64 = 1u64;

#[inline]
const fn pack_wb_epoch(flushing: bool, generation: u64) -> u64 {
    (generation << 1) | if flushing { WB_FLAG_FLUSHING } else { 0 }
}

#[inline]
const fn unpack_wb_epoch(raw: u64) -> (bool, u64) {
    ((raw & WB_FLAG_FLUSHING) != 0, raw >> 1)
}

/// Lock-free epoch-tagged flush coordinator packing `(flushing: 1b, generation: 63b)`
/// into one [`AtomicU64`]. Rejects stale and out-of-range (`> MAX_WB_GEN`) tokens so
/// masked-epoch aliasing is impossible.
pub struct AtomicWriteBufferEpoch {
    state: AtomicU64,
}

impl Default for AtomicWriteBufferEpoch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicWriteBufferEpoch {
    /// Creates a new idle coordinator at generation `1`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(pack_wb_epoch(false, 1)),
        }
    }

    /// Returns `(flushing, generation)` observed with `Acquire` ordering.
    #[must_use]
    pub fn state(&self) -> (bool, u64) {
        unpack_wb_epoch(self.state.load(Ordering::Acquire))
    }

    /// Claims exclusive flush ownership (`Idle, g -> Flushing, g`).
    /// Returns `None` if a flush is already active or generation reached [`MAX_WB_GEN`].
    pub fn begin_flush(&self) -> Option<u64> {
        let cur = self.state.load(Ordering::Acquire);
        let (flushing, gen_id) = unpack_wb_epoch(cur);
        if flushing || gen_id == 0 || gen_id >= MAX_WB_GEN {
            return None;
        }
        let next = pack_wb_epoch(true, gen_id);
        self.state
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| gen_id)
    }

    /// Commits an active flush (`Flushing, g -> Idle, g + 1`) iff `expected_gen` matches.
    pub fn commit_flush(&self, expected_gen: u64) -> bool {
        if expected_gen == 0 || expected_gen >= MAX_WB_GEN {
            return false;
        }
        let expected = pack_wb_epoch(true, expected_gen);
        let next = pack_wb_epoch(false, expected_gen + 1);
        self.state
            .compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Aborts an active flush without advancing generation (`Flushing, g -> Idle, g`).
    pub fn abort_flush(&self, expected_gen: u64) -> bool {
        if expected_gen == 0 || expected_gen > MAX_WB_GEN {
            return false;
        }
        let expected = pack_wb_epoch(true, expected_gen);
        let next = pack_wb_epoch(false, expected_gen);
        self.state
            .compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Scrub verification outcome for one replicated logical block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrubRepairDecision {
    /// Every replica checksum matched; no repair required.
    Clean,
    /// At least one replica matched and corrupt copies can be healed from `source_idx`.
    RepairFromReplica {
        /// Index of a healthy source replica (`< replica_count`).
        source_idx: usize,
        /// Bitmask of corrupt target replicas to overwrite.
        target_mask: u8,
        /// 1-based repair attempt number (`<= max_repair_attempts`).
        attempt: u8,
    },
    /// Healthy copy exists, but retry ceiling `max_repair_attempts` was reached.
    RepairExhausted,
    /// Zero valid replicas exist; fail closed without fabricating data.
    Unrecoverable,
}

/// Evaluates whether a replicated block is clean, healable within bounded retries,
/// retry-exhausted, or unrecoverable (`DAB-1213`).
pub fn evaluate_self_heal_scrub(
    valid_mask: u8,
    replica_count: usize,
    prior_attempts: u8,
    max_repair_attempts: u8,
    raw_lba: u64,
) -> Result<ScrubRepairDecision, XpollError> {
    if raw_lba == XPOLL_POISON_U64 {
        return Err(XpollError::HardwarePoison);
    }
    if replica_count == 0
        || replica_count > MAX_SCRUB_REPLICAS
        || max_repair_attempts == 0
        || max_repair_attempts > MAX_SCRUB_REPAIRS
    {
        return Err(XpollError::InvalidParam);
    }
    let all_mask: u8 = if replica_count == 8 {
        0xFF
    } else {
        (1u8 << replica_count) - 1
    };
    let live_valid = valid_mask & all_mask;
    if live_valid == all_mask {
        return Ok(ScrubRepairDecision::Clean);
    }
    if live_valid == 0 {
        return Ok(ScrubRepairDecision::Unrecoverable);
    }
    if prior_attempts >= max_repair_attempts {
        return Ok(ScrubRepairDecision::RepairExhausted);
    }
    let source_idx = live_valid.trailing_zeros() as usize;
    let target_mask = all_mask & !live_valid;
    Ok(ScrubRepairDecision::RepairFromReplica {
        source_idx,
        target_mask,
        attempt: prior_attempts + 1,
    })
}

/// Exact checked scrub outcome counters (`clean + repaired + exhausted + unrecoverable == total`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScrubStats {
    /// Total blocks inspected.
    pub checked: u64,
    /// Blocks with all replicas valid.
    pub clean: u64,
    /// Blocks scheduled/healed from a healthy replica.
    pub repaired: u64,
    /// Blocks whose retry budget was exhausted.
    pub exhausted: u64,
    /// Blocks with zero healthy replicas.
    pub unrecoverable: u64,
}

impl ScrubStats {
    /// Records one [`ScrubRepairDecision`] using checked increments.
    pub fn record(&mut self, decision: ScrubRepairDecision) -> Result<(), XpollError> {
        let next_checked = self.checked.checked_add(1).ok_or(XpollError::Overflow)?;
        match decision {
            ScrubRepairDecision::Clean => {
                self.clean = self.clean.checked_add(1).ok_or(XpollError::Overflow)?;
            }
            ScrubRepairDecision::RepairFromReplica { .. } => {
                self.repaired = self.repaired.checked_add(1).ok_or(XpollError::Overflow)?;
            }
            ScrubRepairDecision::RepairExhausted => {
                self.exhausted = self.exhausted.checked_add(1).ok_or(XpollError::Overflow)?;
            }
            ScrubRepairDecision::Unrecoverable => {
                self.unrecoverable = self
                    .unrecoverable
                    .checked_add(1)
                    .ok_or(XpollError::Overflow)?;
            }
        }
        self.checked = next_checked;
        Ok(())
    }

    /// Returns `true` iff counters satisfy exact conservation.
    #[must_use]
    pub fn is_conserved(&self) -> bool {
        self.clean
            .checked_add(self.repaired)
            .and_then(|v| v.checked_add(self.exhausted))
            .and_then(|v| v.checked_add(self.unrecoverable))
            == Some(self.checked)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn tier_placement_hysteresis_fallback_and_poison() {
        let mut caps = TierCapacity::new([8192, 16384, 65536]).unwrap();
        let policy = TierPolicy {
            promote_hits: 4,
            demote_age_txgs: 64,
            hot_reserve_bytes: 1024,
            warm_reserve_bytes: 0,
        };

        // Metadata prefers HotNvme and may consume reserved headroom.
        let meta = TierHint {
            size_bytes: 8192,
            is_metadata: true,
            access_count: 1,
            age_txgs: 100,
        };
        assert_eq!(
            classify_and_place_tier(meta, policy, caps),
            Ok(StorageTier::HotNvme)
        );

        // Hot data promotes to HotNvme when above reserve; falls back to WarmNvme otherwise.
        let hot = TierHint {
            size_bytes: 4096,
            is_metadata: false,
            access_count: 8,
            age_txgs: 2,
        };
        assert_eq!(
            classify_and_place_tier(hot, policy, caps),
            Ok(StorageTier::HotNvme)
        );
        caps.charge(StorageTier::HotNvme, 5000).unwrap();
        assert_eq!(
            classify_and_place_tier(hot, policy, caps),
            Ok(StorageTier::WarmNvme)
        );

        // Aged data demotes to ColdArchive.
        let cold = TierHint {
            size_bytes: 4096,
            is_metadata: false,
            access_count: 1,
            age_txgs: 128,
        };
        assert_eq!(
            classify_and_place_tier(cold, policy, caps),
            Ok(StorageTier::ColdArchive)
        );

        // Poison inputs fail closed.
        assert_eq!(
            classify_and_place_tier(
                TierHint {
                    size_bytes: XPOLL_POISON_U64,
                    ..hot
                },
                policy,
                caps,
            ),
            Err(XpollError::HardwarePoison)
        );

        // Migrate conserves exact bytes.
        caps.charge(StorageTier::ColdArchive, 4096).unwrap();
        caps.migrate(StorageTier::ColdArchive, StorageTier::WarmNvme, 4096)
            .unwrap();
        assert_eq!(caps.used, [5000, 4096, 0]);
        assert_eq!(
            caps.migrate(StorageTier::ColdArchive, StorageTier::WarmNvme, 1),
            Err(XpollError::AccountingViolation)
        );
    }

    #[test]
    fn coalescing_buffer_dedups_orders_and_enforces_epoch_guards() {
        let mut buf = CoalescingMetaBuffer::new(2, 16).unwrap();
        let k1 = MetaWriteKey {
            objset_id: 1,
            object_id: 20,
            offset: 4096,
        };
        let k2 = MetaWriteKey {
            objset_id: 1,
            object_id: 10,
            offset: 0,
        };
        assert_eq!(buf.upsert(k1, vec![1; 8]), Ok(CoalesceOutcome::Inserted));
        assert_eq!(buf.upsert(k1, vec![2; 6]), Ok(CoalesceOutcome::Coalesced));
        assert_eq!(buf.len(), 1);
        assert_eq!(buf.bytes_used(), 6);
        assert_eq!(buf.upsert(k2, vec![3; 10]), Ok(CoalesceOutcome::Inserted));
        assert_eq!(buf.bytes_used(), 16);

        // Over budget and poison key rejected.
        let k3 = MetaWriteKey {
            objset_id: 1,
            object_id: 30,
            offset: 0,
        };
        assert_eq!(buf.upsert(k3, vec![4; 1]), Err(XpollError::NoSpace));
        assert_eq!(
            buf.upsert(
                MetaWriteKey {
                    objset_id: XPOLL_POISON_U64,
                    ..k3
                },
                vec![1],
            ),
            Err(XpollError::HardwarePoison)
        );

        let drained = buf.drain_sorted();
        assert!(buf.is_empty());
        assert_eq!(buf.bytes_used(), 0);
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].key, k2);
        assert_eq!(drained[1].key, k1);
        assert_eq!(drained[1].payload, vec![2; 6]);

        // Epoch aliasing guard: forged high bit must fail commit/abort.
        let ep = AtomicWriteBufferEpoch::new();
        let g = ep.begin_flush().unwrap();
        assert_eq!(g, 1);
        assert_eq!(ep.begin_flush(), None);
        assert!(!ep.commit_flush(g | (1u64 << 63)));
        assert!(!ep.abort_flush(g | (1u64 << 63)));
        assert!(ep.commit_flush(g));
        assert_eq!(ep.state(), (false, 2));
        assert!(!ep.commit_flush(g));
    }

    #[test]
    fn self_heal_scrub_and_stats_conservation() {
        let mut stats = ScrubStats::default();
        let d1 = evaluate_self_heal_scrub(0b111, 3, 0, 2, 100).unwrap();
        let d2 = evaluate_self_heal_scrub(0b101, 3, 0, 2, 100).unwrap();
        let d3 = evaluate_self_heal_scrub(0b101, 3, 2, 2, 100).unwrap();
        let d4 = evaluate_self_heal_scrub(0b000, 3, 0, 2, 100).unwrap();
        assert_eq!(d1, ScrubRepairDecision::Clean);
        assert_eq!(
            d2,
            ScrubRepairDecision::RepairFromReplica {
                source_idx: 0,
                target_mask: 0b010,
                attempt: 1,
            }
        );
        assert_eq!(d3, ScrubRepairDecision::RepairExhausted);
        assert_eq!(d4, ScrubRepairDecision::Unrecoverable);
        assert_eq!(
            evaluate_self_heal_scrub(0b111, 3, 0, 2, XPOLL_POISON_U64),
            Err(XpollError::HardwarePoison)
        );
        for d in [d1, d2, d3, d4] {
            stats.record(d).unwrap();
        }
        assert_eq!(stats.checked, 4);
        assert!(stats.is_conserved());
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use crate::sync_prim::Arc;
    use loom::thread;

    #[test]
    fn loom_wb_epoch_exclusive_flush_and_stale_reject() {
        loom::model(|| {
            let ep = Arc::new(AtomicWriteBufferEpoch::new());
            let e1 = Arc::clone(&ep);
            let e2 = Arc::clone(&ep);
            let t1 = thread::spawn(move || e1.begin_flush());
            let t2 = thread::spawn(move || e2.begin_flush());
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            let winners = usize::from(r1.is_some()) + usize::from(r2.is_some());
            assert_eq!(winners, 1);
            let g = r1.or(r2).unwrap();
            assert!(!ep.commit_flush(g | (1u64 << 63)));
            assert!(ep.commit_flush(g));
            assert_eq!(ep.state(), (false, g + 1));
        });
    }

    #[test]
    fn loom_wb_epoch_commit_vs_abort_mutual_exclusion() {
        loom::model(|| {
            let ep = Arc::new(AtomicWriteBufferEpoch::new());
            let g = ep.begin_flush().unwrap();
            let e1 = Arc::clone(&ep);
            let e2 = Arc::clone(&ep);
            let t_commit = thread::spawn(move || e1.commit_flush(g));
            let t_abort = thread::spawn(move || e2.abort_flush(g));
            let committed = t_commit.join().unwrap();
            let aborted = t_abort.join().unwrap();
            assert_ne!(committed, aborted);
            let (flushing, cur_g) = ep.state();
            assert!(!flushing);
            assert_eq!(cur_g, if committed { g + 1 } else { g });
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_tier_capacity_conserves_and_rejects_poison() {
        let hot_tot: u64 = kani::any();
        let warm_tot: u64 = kani::any();
        let cold_tot: u64 = kani::any();
        if let Ok(mut caps) = TierCapacity::new([hot_tot, warm_tot, cold_tot]) {
            let b: u64 = kani::any();
            if caps.charge(StorageTier::HotNvme, b).is_ok() {
                assert!(b > 0 && b != XPOLL_POISON_U64);
                assert!(caps.used[0] <= caps.total[0]);
                assert_eq!(caps.free_bytes(StorageTier::HotNvme).unwrap() + b, hot_tot);
                caps.uncharge(StorageTier::HotNvme, b).unwrap();
                assert_eq!(caps.used[0], 0);
            }
        }
    }

    #[kani::proof]
    fn kani_wb_epoch_rejects_masked_and_stale_tokens() {
        let ep = AtomicWriteBufferEpoch::new();
        let g = ep.begin_flush().unwrap();
        let bad: u64 = kani::any();
        if bad != g {
            assert!(!ep.commit_flush(bad));
            assert!(!ep.abort_flush(bad));
        }
        assert!(!ep.commit_flush(g | (1u64 << 63)));
        assert!(ep.commit_flush(g));
        assert!(!ep.commit_flush(g));
    }

    #[kani::proof]
    fn kani_self_heal_scrub_bounded_and_fail_closed() {
        let valid_mask: u8 = kani::any();
        let replica_count: usize = (kani::any::<u8>() % 10) as usize;
        let prior: u8 = kani::any();
        let max_rep: u8 = kani::any();
        let lba: u64 = kani::any();
        if let Ok(dec) = evaluate_self_heal_scrub(valid_mask, replica_count, prior, max_rep, lba) {
            assert!(lba != XPOLL_POISON_U64);
            assert!((1..=MAX_SCRUB_REPLICAS).contains(&replica_count));
            assert!((1..=MAX_SCRUB_REPAIRS).contains(&max_rep));
            if let ScrubRepairDecision::RepairFromReplica {
                source_idx,
                target_mask,
                attempt,
            } = dec
            {
                assert!(source_idx < replica_count);
                assert!(target_mask != 0);
                assert!(attempt <= max_rep);
                assert!((valid_mask & (1u8 << source_idx)) != 0);
            }
        }
    }
}
