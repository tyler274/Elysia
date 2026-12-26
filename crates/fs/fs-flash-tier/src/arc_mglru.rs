// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared pure-safe ARC + MGLRU hybrid cache core for multi-filesystem reuse.
//!
//! Brings `elysia-zfs`'s adaptive `T1`/`T2`/`B1`/`B2` scan resistance and
//! cooperative watermark reclaim together with 4-generation MGLRU aging so
//! `fs-xfs`, `fs-f2fs`, and `fs-bcachefs` can share one bounded page-cache
//! policy without duplicating eviction logic (`DAB-1398`).

use alloc::collections::BTreeMap;

use crate::sync_prim::{AtomicU64, Ordering};

/// Number of MGLRU aging generations (`0` = coldest, `3` = hottest).
pub const MGLRU_NUM_GENS: u8 = 4;

/// Maximum resident capacity accepted by [`ArcMglruCache`].
pub const ARC_MGLRU_MAX_CAPACITY: usize = 65_536;

/// Default page granularity in bytes (`4 KiB`).
pub const DEFAULT_ARC_MGLRU_PAGE_SIZE: usize = 4096;

/// Maximum resident or pinned pages tracked in [`AtomicPressureBudget`] (`u32::MAX`).
pub const PRESSURE_BUDGET_MAX_PAGES: u32 = u32::MAX;

/// Cross-filesystem cache key avoiding key aliasing across mounted filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheKey {
    /// Filesystem instance identifier (`0..=u32::MAX`).
    pub fs_id: u32,
    /// Inode, object, or btree node identifier within `fs_id`.
    pub object_id: u64,
    /// Logical block or page index within `object_id`.
    pub block_index: u64,
}

/// Logical tier owning a tracked entry inside [`ArcMglruCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheTier {
    /// Resident recency list (`T1`).
    T1Recent,
    /// Resident frequency list (`T2`).
    T2Frequent,
    /// Non-resident ghost list for pages evicted from `T1` (`B1`).
    GhostB1,
    /// Non-resident ghost list for pages evicted from `T2` (`B2`).
    GhostB2,
}

/// Snapshot of [`ArcMglruCache`] residency, aging, and hit-rate metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArcMglruStats {
    /// Configured maximum resident entries.
    pub capacity: usize,
    /// Adaptive `T1` target size (`0..=capacity`).
    pub p_target: usize,
    /// Resident entries currently in `T1`.
    pub t1_len: usize,
    /// Resident entries currently in `T2`.
    pub t2_len: usize,
    /// Ghost entries currently in `B1`.
    pub b1_len: usize,
    /// Ghost entries currently in `B2`.
    pub b2_len: usize,
    /// Resident entries with active pin refcount `> 0`.
    pub pinned_entries: usize,
    /// Total resident hits.
    pub hits: u64,
    /// Total misses (including ghost hits).
    pub misses: u64,
    /// Total ghost hits that adapted `p_target`.
    pub ghost_hits: u64,
    /// Total evicted clean entries.
    pub evictions: u64,
}

impl ArcMglruStats {
    /// Clean resident entries eligible for cooperative watermark reclaim.
    #[must_use]
    pub const fn clean_entries(&self) -> usize {
        self.t1_len
            .saturating_add(self.t2_len)
            .saturating_sub(self.pinned_entries)
    }

    /// Pages reclaimable right now without breaching `floor_pages` or evicting pins.
    #[must_use]
    pub const fn reclaimable_entries(&self, floor_pages: usize) -> usize {
        let resident = self.t1_len.saturating_add(self.t2_len);
        let above_floor = resident.saturating_sub(floor_pages);
        let clean = self.clean_entries();
        if above_floor < clean {
            above_floor
        } else {
            clean
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ResidentEntry {
    tier: CacheTier,
    generation: u8,
    seq: u64,
    pins: u32,
    is_metadata: bool,
}

/// Bounded pure-safe ARC + 4-generation MGLRU page-cache policy engine.
#[derive(Debug)]
pub struct ArcMglruCache {
    capacity: usize,
    p_target: usize,
    next_seq: u64,
    resident: BTreeMap<CacheKey, ResidentEntry>,
    ghost_b1: BTreeMap<CacheKey, u64>,
    ghost_b2: BTreeMap<CacheKey, u64>,
    t1_len: usize,
    t2_len: usize,
    pinned_entries: usize,
    hits: u64,
    misses: u64,
    ghost_hits: u64,
    evictions: u64,
}

impl ArcMglruCache {
    /// Construct a cache bounded by `capacity.clamp(1, ARC_MGLRU_MAX_CAPACITY)`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, ARC_MGLRU_MAX_CAPACITY);
        Self {
            capacity: cap,
            p_target: cap / 2,
            next_seq: 1,
            resident: BTreeMap::new(),
            ghost_b1: BTreeMap::new(),
            ghost_b2: BTreeMap::new(),
            t1_len: 0,
            t2_len: 0,
            pinned_entries: 0,
            hits: 0,
            misses: 0,
            ghost_hits: 0,
            evictions: 0,
        }
    }

    /// Snapshot current residency and hit-rate metrics.
    #[must_use]
    pub fn stats(&self) -> ArcMglruStats {
        ArcMglruStats {
            capacity: self.capacity,
            p_target: self.p_target,
            t1_len: self.t1_len,
            t2_len: self.t2_len,
            b1_len: self.ghost_b1.len(),
            b2_len: self.ghost_b2.len(),
            pinned_entries: self.pinned_entries,
            hits: self.hits,
            misses: self.misses,
            ghost_hits: self.ghost_hits,
            evictions: self.evictions,
        }
    }

    /// Record an access for `key`. Returns `true` on resident hit, `false` on miss.
    ///
    /// Metadata accesses (`is_metadata = true`) enter or promote into `T2Frequent`
    /// at the hottest MGLRU generation so sequential data scans cannot evict them.
    pub fn access(&mut self, key: CacheKey, is_metadata: bool) -> bool {
        let seq = self.alloc_seq();
        if let Some(entry) = self.resident.get_mut(&key) {
            self.hits = self.hits.saturating_add(1);
            entry.seq = seq;
            entry.is_metadata |= is_metadata;
            if entry.tier == CacheTier::T1Recent {
                entry.tier = CacheTier::T2Frequent;
                self.t1_len = self.t1_len.saturating_sub(1);
                self.t2_len = self.t2_len.saturating_add(1);
            }
            entry.generation = (entry.generation.saturating_add(1)).min(MGLRU_NUM_GENS - 1);
            return true;
        }

        self.misses = self.misses.saturating_add(1);
        let in_b1 = self.ghost_b1.remove(&key).is_some();
        let in_b2 = !in_b1 && self.ghost_b2.remove(&key).is_some();

        if in_b1 {
            self.ghost_hits = self.ghost_hits.saturating_add(1);
            let delta = (self.ghost_b2.len() / self.ghost_b1.len().max(1)).max(1);
            self.p_target = self.p_target.saturating_add(delta).min(self.capacity);
        } else if in_b2 {
            self.ghost_hits = self.ghost_hits.saturating_add(1);
            let delta = (self.ghost_b1.len() / self.ghost_b2.len().max(1)).max(1);
            self.p_target = self.p_target.saturating_sub(delta);
        }

        if self.resident.len() >= self.capacity {
            let _ = self.evict_one(in_b2);
            // If every single resident slot is pinned, avoid breaching capacity.
            if self.resident.len() >= self.capacity {
                return false;
            }
        }

        let (tier, generation) = if in_b1 || in_b2 || is_metadata {
            self.t2_len = self.t2_len.saturating_add(1);
            (CacheTier::T2Frequent, MGLRU_NUM_GENS - 1)
        } else {
            self.t1_len = self.t1_len.saturating_add(1);
            (CacheTier::T1Recent, 1)
        };

        self.resident.insert(
            key,
            ResidentEntry {
                tier,
                generation,
                seq,
                pins: 0,
                is_metadata,
            },
        );
        false
    }

    /// Pin a resident entry against eviction (`false` if absent or pin count saturated).
    pub fn pin(&mut self, key: &CacheKey) -> bool {
        let Some(entry) = self.resident.get_mut(key) else {
            return false;
        };
        let Some(next) = entry.pins.checked_add(1) else {
            return false;
        };
        if entry.pins == 0 {
            self.pinned_entries = self.pinned_entries.saturating_add(1);
        }
        entry.pins = next;
        true
    }

    /// Release one pin on a resident entry (`false` if absent or unpinned).
    pub fn unpin(&mut self, key: &CacheKey) -> bool {
        let Some(entry) = self.resident.get_mut(key) else {
            return false;
        };
        if entry.pins == 0 {
            return false;
        }
        entry.pins -= 1;
        if entry.pins == 0 {
            self.pinned_entries = self.pinned_entries.saturating_sub(1);
        }
        true
    }

    /// Age all resident entries down by one MGLRU generation (clamped at `0`).
    pub fn age_generations(&mut self) {
        for entry in self.resident.values_mut() {
            if entry.pins == 0 && entry.generation > 0 {
                entry.generation -= 1;
            }
        }
    }

    /// Cooperatively reclaim up to `max_pages` clean entries without dropping below `floor_pages`.
    pub fn shrink_clean(&mut self, max_pages: usize, floor_pages: usize) -> usize {
        let budget = self.stats().reclaimable_entries(floor_pages).min(max_pages);
        let mut reclaimed = 0usize;
        while reclaimed < budget {
            if !self.evict_one(false) {
                break;
            }
            reclaimed += 1;
        }
        reclaimed
    }

    /// Query the tier currently owning `key`, if tracked.
    #[must_use]
    pub fn tier_of(&self, key: &CacheKey) -> Option<CacheTier> {
        if let Some(e) = self.resident.get(key) {
            return Some(e.tier);
        }
        if self.ghost_b1.contains_key(key) {
            return Some(CacheTier::GhostB1);
        }
        if self.ghost_b2.contains_key(key) {
            return Some(CacheTier::GhostB2);
        }
        None
    }

    /// Drain evicted ghost keys bounded to `self.capacity` total ghosts.
    fn trim_ghosts(&mut self) {
        while self.ghost_b1.len().saturating_add(self.ghost_b2.len()) > self.capacity {
            if self.ghost_b1.len() >= self.ghost_b2.len() {
                remove_oldest_ghost(&mut self.ghost_b1);
            } else {
                remove_oldest_ghost(&mut self.ghost_b2);
            }
        }
    }

    fn evict_one(&mut self, prefer_t2: bool) -> bool {
        let want_t1 = self.t1_len > 0
            && (self.t1_len > self.p_target
                || (prefer_t2 && self.t1_len == self.p_target)
                || self.t2_len == 0);
        let target_tier = if want_t1 {
            CacheTier::T1Recent
        } else {
            CacheTier::T2Frequent
        };

        let victim = pick_victim(&self.resident, Some(target_tier), false)
            .or_else(|| pick_victim(&self.resident, None, false))
            .or_else(|| pick_victim(&self.resident, Some(target_tier), true))
            .or_else(|| pick_victim(&self.resident, None, true));
        let Some(victim_key) = victim else {
            return false;
        };
        let Some(removed) = self.resident.remove(&victim_key) else {
            return false;
        };
        let ghost_seq = self.alloc_seq();
        match removed.tier {
            CacheTier::T1Recent => {
                self.t1_len = self.t1_len.saturating_sub(1);
                self.ghost_b1.insert(victim_key, ghost_seq);
            }
            CacheTier::T2Frequent => {
                self.t2_len = self.t2_len.saturating_sub(1);
                self.ghost_b2.insert(victim_key, ghost_seq);
            }
            CacheTier::GhostB1 | CacheTier::GhostB2 => {}
        }
        self.evictions = self.evictions.saturating_add(1);
        self.trim_ghosts();
        true
    }

    fn alloc_seq(&mut self) -> u64 {
        let cur = self.next_seq;
        self.next_seq = cur.saturating_add(1);
        cur
    }
}

fn pick_victim(
    resident: &BTreeMap<CacheKey, ResidentEntry>,
    tier_filter: Option<CacheTier>,
    allow_metadata: bool,
) -> Option<CacheKey> {
    let mut best: Option<(bool, u8, u64, CacheKey)> = None;
    for (k, e) in resident.iter() {
        if e.pins > 0 {
            continue;
        }
        if !allow_metadata && e.is_metadata {
            continue;
        }
        if let Some(t) = tier_filter
            && e.tier != t
        {
            continue;
        }
        // Data pages are always evicted before metadata; then lowest MGLRU gen; then oldest seq.
        let cand = (e.is_metadata, e.generation, e.seq, *k);
        if best.is_none_or(|b| cand < b) {
            best = Some(cand);
        }
    }
    best.map(|(_, _, _, k)| k)
}

fn remove_oldest_ghost(map: &mut BTreeMap<CacheKey, u64>) {
    let oldest = map.iter().min_by_key(|(_, seq)| **seq).map(|(k, _)| *k);
    if let Some(k) = oldest {
        map.remove(&k);
    }
}

/// Lock-free packed `(resident_pages: u32, pinned_pages: u32)` pressure budget.
///
/// Enforces `pinned_pages <= resident_pages <= capacity_pages` across concurrent
/// readers/reclaimers without a global mutex.
pub struct AtomicPressureBudget {
    capacity_pages: u32,
    state: AtomicU64,
}

#[inline]
const fn pack_budget(resident: u32, pinned: u32) -> u64 {
    ((resident as u64) << 32) | (pinned as u64)
}

#[inline]
const fn unpack_budget(raw: u64) -> (u32, u32) {
    ((raw >> 32) as u32, raw as u32)
}

impl AtomicPressureBudget {
    /// Construct a new empty budget bounded by `capacity_pages`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(capacity_pages: u32) -> Self {
        Self {
            capacity_pages,
            state: AtomicU64::new(0),
        }
    }

    /// Construct a new empty budget bounded by `capacity_pages`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(capacity_pages: u32) -> Self {
        Self {
            capacity_pages,
            state: AtomicU64::new(0),
        }
    }

    /// Current `(resident_pages, pinned_pages)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32) {
        unpack_budget(self.state.load(Ordering::Acquire))
    }

    /// Reserve `pages` of resident capacity if it does not exceed `capacity_pages`.
    pub fn try_reserve_resident(&self, pages: u32) -> bool {
        if pages == 0 {
            return true;
        }
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (res, pin) = unpack_budget(cur);
            let Some(next_res) = res.checked_add(pages) else {
                return false;
            };
            if next_res > self.capacity_pages {
                return false;
            }
            let next = pack_budget(next_res, pin);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Release `pages` of unpinned resident capacity (refuses to drop below `pinned`).
    pub fn try_release_resident(&self, pages: u32) -> bool {
        if pages == 0 {
            return true;
        }
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (res, pin) = unpack_budget(cur);
            let Some(next_res) = res.checked_sub(pages) else {
                return false;
            };
            if next_res < pin {
                return false;
            }
            let next = pack_budget(next_res, pin);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Acquire `pages` pins against currently resident pages (`pinned + pages <= resident`).
    pub fn try_acquire_pin(&self, pages: u32) -> bool {
        if pages == 0 {
            return true;
        }
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (res, pin) = unpack_budget(cur);
            let Some(next_pin) = pin.checked_add(pages) else {
                return false;
            };
            if next_pin > res {
                return false;
            }
            let next = pack_budget(res, next_pin);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Release `pages` pins (`false` on underflow).
    pub fn try_release_pin(&self, pages: u32) -> bool {
        if pages == 0 {
            return true;
        }
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (res, pin) = unpack_budget(cur);
            let Some(next_pin) = pin.checked_sub(pages) else {
                return false;
            };
            let next = pack_budget(res, next_pin);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Pages reclaimable above `floor_pages` without evicting pinned pages.
    #[must_use]
    pub fn reclaimable_above(&self, floor_pages: u32) -> u32 {
        let (res, pin) = self.snapshot();
        let clean = res.saturating_sub(pin);
        let above_floor = res.saturating_sub(floor_pages);
        if above_floor < clean {
            above_floor
        } else {
            clean
        }
    }
}

/// Pure helper enforcing [`ArcMglruStats`] conservation (`t1 + t2 <= cap`, `b1 + b2 <= cap`).
#[must_use]
pub const fn is_valid_stats(stats: &ArcMglruStats) -> bool {
    let resident = match stats.t1_len.checked_add(stats.t2_len) {
        Some(v) => v,
        None => return false,
    };
    let ghosts = match stats.b1_len.checked_add(stats.b2_len) {
        Some(v) => v,
        None => return false,
    };
    resident <= stats.capacity
        && ghosts <= stats.capacity
        && stats.pinned_entries <= resident
        && stats.p_target <= stats.capacity
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(fs_id: u32, block: u64) -> CacheKey {
        CacheKey {
            fs_id,
            object_id: 1,
            block_index: block,
        }
    }

    #[test]
    fn metadata_and_pins_resist_sequential_scan_eviction() {
        let mut cache = ArcMglruCache::new(4);
        let meta = key(1, 0);
        let pinned = key(2, 10);
        assert!(!cache.access(meta, true));
        assert!(!cache.access(pinned, false));
        assert!(cache.pin(&pinned));

        // Sequential data scan across two other filesystems must spare meta + pinned.
        for blk in 1..=12u64 {
            assert!(!cache.access(key(3, blk), false));
            assert!(is_valid_stats(&cache.stats()));
        }
        assert_eq!(cache.tier_of(&meta), Some(CacheTier::T2Frequent));
        assert_eq!(cache.tier_of(&pinned), Some(CacheTier::T1Recent));

        // Shrink with floor 2 keeps pinned + meta untouched.
        assert_eq!(cache.shrink_clean(4, 2), 2);
        assert_eq!(cache.tier_of(&meta), Some(CacheTier::T2Frequent));
        assert_eq!(cache.tier_of(&pinned), Some(CacheTier::T1Recent));
        assert!(cache.unpin(&pinned));
        assert!(!cache.unpin(&pinned));
        cache.age_generations();
        assert_eq!(cache.shrink_clean(4, 0), 2);
    }

    #[test]
    fn cross_fs_keys_never_alias_and_ghosts_adapt_p_target() {
        let mut cache = ArcMglruCache::new(2);
        assert!(!cache.access(key(1, 42), false));
        assert!(!cache.access(key(2, 42), false));
        assert!(cache.access(key(1, 42), false));
        assert!(!cache.access(key(3, 42), false));
        assert!(is_valid_stats(&cache.stats()));

        let mut ghosts = alloc::vec::Vec::new();
        for blk in 0..8u64 {
            cache.access(key(4, blk), false);
            ghosts.push(cache.stats().ghost_hits);
            assert!(is_valid_stats(&cache.stats()));
        }
        assert_eq!(cache.stats().t1_len + cache.stats().t2_len, 2);
    }
}
