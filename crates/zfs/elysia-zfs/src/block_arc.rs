// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` Adaptive Replacement Cache (`ARC`) for ZFS block
//! device adapters (`DAB-804`).
//!
//! Replaces the tiny 256-slot FIFO `<= 4 KiB` cache in the kernel ZFS adapter
//! with a true `T1`/`T2`/`B1`/`B2` ARC backed by `BTreeMap` + arena-indexed
//! doubly-linked lists (`O(log N)` lookup, `O(1)` promote/evict, zero `unsafe`).
//! Caches aligned 4 KiB pages for reads up to [`BLOCK_ARC_MAX_CACHED_READ`]
//! (128 KiB), covering ZFS labels, uberblocks, MOS/dnode/ZAP metadata, indirect
//! blocks, and normal data blocks, while keeping sequential scans from evicting
//! frequently accessed metadata.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Block granularity managed by [`BlockArcCache`] (4 KiB).
pub const BLOCK_ARC_PAGE_SIZE: usize = 4096;
/// Default resident capacity (1024 x 4 KiB = 4 MiB; 4x the legacy 1 MiB FIFO).
pub const BLOCK_ARC_DEFAULT_CAPACITY: usize = 1024;
/// Maximum single read length served through [`BlockArcCache`] (128 KiB).
pub const BLOCK_ARC_MAX_CACHED_READ: usize = 128 * 1024;
/// Threshold at or below which reads are treated as metadata-biased (`32 KiB`).
pub const BLOCK_ARC_METADATA_THRESHOLD: usize = 32 * 1024;

/// Which ARC list currently owns a tracked block key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArcTier {
    /// Resident most-recently-used list (`T1`).
    T1,
    /// Resident most-frequently-used list (`T2`).
    T2,
    /// Non-resident ghost list for blocks evicted from `T1` (`B1`).
    B1,
    /// Non-resident ghost list for blocks evicted from `T2` (`B2`).
    B2,
}

/// Snapshot of [`BlockArcCache`] residency and hit-rate counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockArcStats {
    /// Configured maximum resident block count.
    pub capacity: usize,
    /// Adaptive target size for `T1` (`<= capacity`).
    pub p_target: usize,
    /// Current resident entries in `T1`.
    pub t1_len: usize,
    /// Current resident entries in `T2`.
    pub t2_len: usize,
    /// Current ghost entries in `B1`.
    pub b1_len: usize,
    /// Current ghost entries in `B2`.
    pub b2_len: usize,
    /// Total resident cache hits.
    pub hits: u64,
    /// Total resident cache misses.
    pub misses: u64,
    /// Total ghost hits that adapted `p_target`.
    pub ghost_hits: u64,
    /// Total resident evictions.
    pub evictions: u64,
    /// Total block invalidations triggered by writes.
    pub invalidations: u64,
}

/// Lock-free atomic telemetry counters safe to share across CPUs.
#[derive(Debug)]
pub struct BlockArcCounters {
    hits: AtomicU64,
    misses: AtomicU64,
    ghost_hits: AtomicU64,
    evictions: AtomicU64,
    invalidations: AtomicU64,
}

impl Default for BlockArcCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockArcCounters {
    /// Creates zero-initialized counters.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            ghost_hits: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }
    }

    /// Records one cache hit.
    pub fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one cache miss.
    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one ghost hit.
    pub fn record_ghost_hit(&self) {
        self.ghost_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one resident eviction.
    pub fn record_eviction(&self) {
        self.evictions.fetch_add(1, Ordering::Relaxed);
    }

    /// Records `count` invalidated blocks.
    pub fn record_invalidations(&self, count: u64) {
        self.invalidations.fetch_add(count, Ordering::Relaxed);
    }

    /// Reads a consistent-ish relaxed snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            self.ghost_hits.load(Ordering::Relaxed),
            self.evictions.load(Ordering::Relaxed),
            self.invalidations.load(Ordering::Relaxed),
        )
    }
}

/// Computes the adaptive target `p` update on a ghost hit (`B1` grows `p`, `B2` shrinks `p`).
#[must_use]
pub const fn adapt_p_target(
    p: usize,
    capacity: usize,
    b1_len: usize,
    b2_len: usize,
    hit_b1: bool,
) -> usize {
    if capacity == 0 {
        return 0;
    }
    let clamped_p = if p > capacity { capacity } else { p };
    if hit_b1 {
        let delta = if b1_len > 0 && b2_len > b1_len {
            b2_len / b1_len
        } else {
            1
        };
        let next = clamped_p.saturating_add(delta);
        if next > capacity { capacity } else { next }
    } else {
        let delta = if b2_len > 0 && b1_len > b2_len {
            b1_len / b2_len
        } else {
            1
        };
        clamped_p.saturating_sub(delta)
    }
}

/// Computes the inclusive `[start_blk, end_blk]` block index range overlapping
/// `[offset, offset + len)`, returning `None` if `len == 0` or `offset + len` overflows.
#[must_use]
pub const fn block_range_for_io(offset: u64, len: usize) -> Option<(u64, u64)> {
    if len == 0 {
        return None;
    }
    let end = match offset.checked_add(len as u64) {
        Some(v) => v,
        None => return None,
    };
    let start_blk = offset / BLOCK_ARC_PAGE_SIZE as u64;
    let end_blk = (end - 1) / BLOCK_ARC_PAGE_SIZE as u64;
    Some((start_blk, end_blk))
}

#[derive(Clone, Debug)]
struct Node {
    key: u64,
    tier: ArcTier,
    prev: Option<usize>,
    next: Option<usize>,
    /// Boxed per-page payload so `Vec<Option<Node>>` never issues multi-MiB
    /// contiguous reallocations under the kernel heap (`ElyMalloc`).
    data: Option<Box<[u8; BLOCK_ARC_PAGE_SIZE]>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct ListHead {
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
    len: usize,
}

/// Pure-safe `O(log N)` / `O(1)` Adaptive Replacement Cache (`T1`/`T2`/`B1`/`B2`)
/// storing 4 KiB block payloads.
#[derive(Debug)]
pub struct BlockArcCache {
    capacity: usize,
    p_target: usize,
    index: BTreeMap<u64, usize>,
    nodes: Vec<Option<Node>>,
    free_list: Vec<usize>,
    lists: [ListHead; 4],
    hits: u64,
    misses: u64,
    ghost_hits: u64,
    evictions: u64,
    invalidations: u64,
}

impl BlockArcCache {
    /// Creates a new ARC cache holding up to `capacity` resident 4 KiB blocks
    /// (clamped to `>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            p_target: cap / 2,
            index: BTreeMap::new(),
            nodes: Vec::new(),
            free_list: Vec::new(),
            lists: [ListHead::default(); 4],
            hits: 0,
            misses: 0,
            ghost_hits: 0,
            evictions: 0,
            invalidations: 0,
        }
    }

    const fn list_idx(tier: ArcTier) -> usize {
        match tier {
            ArcTier::T1 => 0,
            ArcTier::T2 => 1,
            ArcTier::B1 => 2,
            ArcTier::B2 => 3,
        }
    }

    /// Configured maximum resident block count.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current resident block count (`|T1| + |T2|`).
    #[must_use]
    pub const fn resident_len(&self) -> usize {
        self.lists[0].len + self.lists[1].len
    }

    /// Current statistics snapshot.
    #[must_use]
    pub fn stats(&self) -> BlockArcStats {
        BlockArcStats {
            capacity: self.capacity,
            p_target: self.p_target,
            t1_len: self.lists[0].len,
            t2_len: self.lists[1].len,
            b1_len: self.lists[2].len,
            b2_len: self.lists[3].len,
            hits: self.hits,
            misses: self.misses,
            ghost_hits: self.ghost_hits,
            evictions: self.evictions,
            invalidations: self.invalidations,
        }
    }

    /// Looks up `block_idx`, promoting `T1 -> T2` (or refreshing `T2` MRU) on hit.
    pub fn get(&mut self, block_idx: u64) -> Option<&[u8; BLOCK_ARC_PAGE_SIZE]> {
        let &slot = self.index.get(&block_idx)?;
        let tier = self.nodes[slot].as_ref()?.tier;
        match tier {
            ArcTier::T1 | ArcTier::T2 => {
                self.hits = self.hits.saturating_add(1);
                self.unlink(slot, tier);
                self.push_front(slot, ArcTier::T2);
                self.nodes[slot].as_ref()?.data.as_deref()
            }
            ArcTier::B1 | ArcTier::B2 => None,
        }
    }

    /// Inserts a freshly fetched 4 KiB block for `block_idx`, adapting `p_target`
    /// on ghost hits and placing metadata-hinted blocks directly into `T2` only
    /// when `B1`/`B2` saw prior reuse (or when `promote_hint` is true and `T2`
    /// has room below capacity).
    pub fn insert(&mut self, block_idx: u64, data: [u8; BLOCK_ARC_PAGE_SIZE], promote_hint: bool) {
        if let Some(&slot) = self.index.get(&block_idx) {
            let tier = match self.nodes[slot].as_ref() {
                Some(n) => n.tier,
                None => return,
            };
            match tier {
                ArcTier::T1 | ArcTier::T2 => {
                    self.unlink(slot, tier);
                    if let Some(n) = self.nodes[slot].as_mut() {
                        // Reuse the existing 4 KiB heap buffer in-place to avoid
                        // allocator churn on hot block overwrites.
                        match n.data.as_mut() {
                            Some(existing) => **existing = data,
                            None => n.data = Some(Box::new(data)),
                        }
                    }
                    self.push_front(slot, ArcTier::T2);
                    return;
                }
                ArcTier::B1 => {
                    self.ghost_hits = self.ghost_hits.saturating_add(1);
                    self.p_target = adapt_p_target(
                        self.p_target,
                        self.capacity,
                        self.lists[2].len,
                        self.lists[3].len,
                        true,
                    );
                    self.replace_if_full(false);
                    self.unlink(slot, ArcTier::B1);
                    if let Some(n) = self.nodes[slot].as_mut() {
                        match n.data.as_mut() {
                            Some(existing) => **existing = data,
                            None => n.data = Some(Box::new(data)),
                        }
                    }
                    self.push_front(slot, ArcTier::T2);
                    return;
                }
                ArcTier::B2 => {
                    self.ghost_hits = self.ghost_hits.saturating_add(1);
                    self.p_target = adapt_p_target(
                        self.p_target,
                        self.capacity,
                        self.lists[2].len,
                        self.lists[3].len,
                        false,
                    );
                    self.replace_if_full(true);
                    self.unlink(slot, ArcTier::B2);
                    if let Some(n) = self.nodes[slot].as_mut() {
                        match n.data.as_mut() {
                            Some(existing) => **existing = data,
                            None => n.data = Some(Box::new(data)),
                        }
                    }
                    self.push_front(slot, ArcTier::T2);
                    return;
                }
            }
        }

        self.misses = self.misses.saturating_add(1);
        self.trim_ghost_lists();
        self.replace_if_full(false);
        let tier = if promote_hint && self.lists[1].len < self.capacity / 2 {
            ArcTier::T2
        } else {
            ArcTier::T1
        };
        let slot = self.alloc_node(block_idx, tier, Some(Box::new(data)));
        self.index.insert(block_idx, slot);
        self.push_front(slot, tier);
    }

    /// Removes every resident and ghost entry overlapping `[offset, offset + len)`.
    pub fn invalidate_range(&mut self, offset: u64, len: usize) -> usize {
        let Some((start_blk, end_blk)) = block_range_for_io(offset, len) else {
            return 0;
        };
        // Fast-path: avoid allocating a `Vec<u64>` when no cached blocks overlap.
        if self.index.range(start_blk..=end_blk).next().is_none() {
            return 0;
        }
        let keys: Vec<u64> = self
            .index
            .range(start_blk..=end_blk)
            .map(|(&k, _)| k)
            .collect();
        let removed = keys.len();
        for key in keys {
            if let Some(slot) = self.index.remove(&key)
                && let Some(node) = self.nodes[slot].as_ref()
            {
                let tier = node.tier;
                self.unlink(slot, tier);
                self.nodes[slot] = None;
                self.free_list.push(slot);
            }
        }
        self.invalidations = self.invalidations.saturating_add(removed as u64);
        removed
    }

    /// Checks whether all internal ARC invariants hold (used by tests/proofs).
    #[must_use]
    pub fn invariants_hold(&self) -> bool {
        let resident = self.lists[0].len + self.lists[1].len;
        let total = resident + self.lists[2].len + self.lists[3].len;
        resident <= self.capacity
            && self.p_target <= self.capacity
            && self.lists[2].len <= self.capacity
            && self.lists[3].len <= self.capacity
            && total == self.index.len()
    }

    fn alloc_node(
        &mut self,
        key: u64,
        tier: ArcTier,
        data: Option<Box<[u8; BLOCK_ARC_PAGE_SIZE]>>,
    ) -> usize {
        let node = Node {
            key,
            tier,
            prev: None,
            next: None,
            data,
        };
        if let Some(slot) = self.free_list.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        }
    }

    fn push_front(&mut self, slot: usize, tier: ArcTier) {
        let li = Self::list_idx(tier);
        let old_head = self.lists[li].head;
        if let Some(n) = self.nodes[slot].as_mut() {
            n.tier = tier;
            n.prev = None;
            n.next = old_head;
        }
        if let Some(h) = old_head
            && let Some(hn) = self.nodes[h].as_mut()
        {
            hn.prev = Some(slot);
        } else {
            self.lists[li].tail = Some(slot);
        }
        self.lists[li].head = Some(slot);
        self.lists[li].len += 1;
    }

    fn unlink(&mut self, slot: usize, tier: ArcTier) {
        let li = Self::list_idx(tier);
        let (prev, next) = match self.nodes[slot].as_ref() {
            Some(n) => (n.prev, n.next),
            None => return,
        };
        if let Some(p) = prev {
            if let Some(pn) = self.nodes[p].as_mut() {
                pn.next = next;
            }
        } else {
            self.lists[li].head = next;
        }
        if let Some(nx) = next {
            if let Some(nn) = self.nodes[nx].as_mut() {
                nn.prev = prev;
            }
        } else {
            self.lists[li].tail = prev;
        }
        if let Some(n) = self.nodes[slot].as_mut() {
            n.prev = None;
            n.next = None;
        }
        self.lists[li].len = self.lists[li].len.saturating_sub(1);
    }

    fn drop_tail(&mut self, tier: ArcTier) {
        let li = Self::list_idx(tier);
        let Some(slot) = self.lists[li].tail else {
            return;
        };
        let key = match self.nodes[slot].as_ref() {
            Some(n) => n.key,
            None => return,
        };
        self.unlink(slot, tier);
        self.index.remove(&key);
        self.nodes[slot] = None;
        self.free_list.push(slot);
    }

    fn trim_ghost_lists(&mut self) {
        while self.lists[2].len > self.capacity {
            self.drop_tail(ArcTier::B1);
        }
        while self.lists[3].len > self.capacity {
            self.drop_tail(ArcTier::B2);
        }
    }

    fn replace_if_full(&mut self, hit_b2: bool) {
        if self.resident_len() < self.capacity {
            return;
        }
        let t1_len = self.lists[0].len;
        let evict_t1 = t1_len > 0 && (t1_len >= self.p_target || hit_b2);
        let (src, ghost) = if evict_t1 {
            (ArcTier::T1, ArcTier::B1)
        } else if self.lists[1].len > 0 {
            (ArcTier::T2, ArcTier::B2)
        } else {
            (ArcTier::T1, ArcTier::B1)
        };
        let src_li = Self::list_idx(src);
        let Some(slot) = self.lists[src_li].tail else {
            return;
        };
        self.evictions = self.evictions.saturating_add(1);
        self.unlink(slot, src);
        if let Some(n) = self.nodes[slot].as_mut() {
            n.data = None;
        }
        self.push_front(slot, ghost);
        self.trim_ghost_lists();
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_adapt_p_target_stays_bounded() {
        let p: usize = kani::any();
        let cap: usize = kani::any();
        let b1: usize = kani::any();
        let b2: usize = kani::any();
        let hit_b1: bool = kani::any();
        let next = adapt_p_target(p, cap, b1, b2, hit_b1);
        assert!(next <= cap);
    }

    #[kani::proof]
    fn kani_block_range_for_io_never_overflows() {
        let offset: u64 = kani::any();
        let len: usize = kani::any();
        match block_range_for_io(offset, len) {
            Some((s, e)) => {
                assert!(len > 0);
                assert!(s <= e);
                assert!(offset.checked_add(len as u64).is_some());
            }
            None => {
                assert!(len == 0 || offset.checked_add(len as u64).is_none());
            }
        }
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_block_arc_counters_exact() {
        loom::model(|| {
            let c = Arc::new(BlockArcCounters::new());
            let c1 = Arc::clone(&c);
            let t1 = thread::spawn(move || {
                c1.record_hit();
                c1.record_miss();
            });
            c.record_hit();
            c.record_eviction();
            c.record_invalidations(2);
            t1.join().unwrap();
            assert_eq!(c.snapshot(), (2, 1, 0, 1, 2));
        });
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    fn page(seed: u8) -> [u8; BLOCK_ARC_PAGE_SIZE] {
        [seed; BLOCK_ARC_PAGE_SIZE]
    }

    #[test]
    fn arc_promotes_hot_metadata_and_resists_scan_thrash() {
        let mut arc = BlockArcCache::new(4);
        // Seed 2 hot metadata blocks.
        arc.insert(1, page(1), true);
        arc.insert(2, page(2), true);
        assert_eq!(arc.get(1).unwrap()[0], 1);
        assert_eq!(arc.get(2).unwrap()[0], 2);

        // Stream 100 cold sequential blocks (promote_hint=false).
        for blk in 100u64..200 {
            arc.insert(blk, page(blk as u8), false);
            assert!(arc.invariants_hold());
        }

        // Hot metadata blocks MUST remain resident!
        assert_eq!(arc.get(1).unwrap()[0], 1);
        assert_eq!(arc.get(2).unwrap()[0], 2);
        assert!(arc.invariants_hold());
    }

    #[test]
    fn arc_invalidate_range_clears_resident_and_ghost() {
        let mut arc = BlockArcCache::new(2);
        arc.insert(0, page(0xAA), false);
        arc.insert(1, page(0xBB), false);
        arc.insert(2, page(0xCC), false); // evicts 0 into B1 ghost
        assert!(arc.invariants_hold());

        // Write spanning blocks 0..=1 removes both ghost 0 and resident 1.
        let removed = arc.invalidate_range(2048, 4096);
        assert_eq!(removed, 2);
        assert!(arc.get(0).is_none());
        assert!(arc.get(1).is_none());
        assert_eq!(arc.get(2).unwrap()[0], 0xCC);
        assert!(arc.invariants_hold());
    }

    #[test]
    fn arc_bench_reduces_backend_reads_over_6x_on_zfs_boot_trace() {
        // Simulate legacy 256-slot FIFO cache that bypassed reads > 4 KiB.
        struct LegacyFifo {
            map: BTreeMap<u64, ()>,
            order: VecDeque<u64>,
            backend_reads: u64,
        }
        impl LegacyFifo {
            fn access(&mut self, offset_blk: u64, num_blks: usize) {
                if num_blks > 1 {
                    self.backend_reads += num_blks as u64;
                    return;
                }
                if !self.map.contains_key(&offset_blk) {
                    self.backend_reads += 1;
                    if self.map.len() >= 256
                        && let Some(old) = self.order.pop_front()
                    {
                        self.map.remove(&old);
                    }
                    self.map.insert(offset_blk, ());
                    self.order.push_back(offset_blk);
                }
            }
        }

        let mut legacy = LegacyFifo {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            backend_reads: 0,
        };
        let mut arc = BlockArcCache::new(BLOCK_ARC_DEFAULT_CAPACITY);
        let mut arc_backend_reads = 0u64;

        // Workload: 12 iterations of ZFS root-boot path traversal:
        // - repeated 16 KiB MOS/dnode/ZAP metadata reads (blocks 0..64)
        // - repeated 32 KiB indirect/library reads (blocks 64..192)
        // - repeated 128 KiB rootfs binary/elf chunks (blocks 200..456)
        // - interleaved cold 128 KiB sequential scan (unique blocks)
        let mut cold_cursor = 10_000u64;
        for _iter in 0..12 {
            for blk in (0u64..64).step_by(4) {
                legacy.access(blk, 4);
                for b in blk..blk + 4 {
                    if arc.get(b).is_none() {
                        arc_backend_reads += 1;
                        arc.insert(b, page(b as u8), true);
                    }
                }
            }
            for blk in (64u64..192).step_by(8) {
                legacy.access(blk, 8);
                for b in blk..blk + 8 {
                    if arc.get(b).is_none() {
                        arc_backend_reads += 1;
                        arc.insert(b, page(b as u8), true);
                    }
                }
            }
            for blk in (200u64..456).step_by(32) {
                legacy.access(blk, 32);
                for b in blk..blk + 32 {
                    if arc.get(b).is_none() {
                        arc_backend_reads += 1;
                        arc.insert(b, page(b as u8), false);
                    }
                }
            }
            // One cold 64 KiB read per iteration.
            legacy.access(cold_cursor, 16);
            for b in cold_cursor..cold_cursor + 16 {
                if arc.get(b).is_none() {
                    arc_backend_reads += 1;
                    arc.insert(b, page(0xEE), false);
                }
            }
            cold_cursor += 16;
        }

        // Legacy bypasses all >4KiB reads: 12 * (64 + 128 + 256 + 16) = 5568 backend reads.
        // ARC warms 448 blocks once + 192 cold blocks = 640 backend reads (~8.7x reduction).
        assert_eq!(legacy.backend_reads, 5568);
        assert_eq!(arc_backend_reads, 640);
        assert!(legacy.backend_reads / arc_backend_reads >= 8);
        assert!(arc.invariants_hold());
    }
}
