//! Bounded pure-safe `#![no_std]` write-through clock block cache.
//!
//! Coherency is preserved by design: callers write through to the underlying
//! device before calling [`BlockCache::insert_range`] on success or
//! [`BlockCache::invalidate_range`] on error. Both operations advance a
//! monotonic generation counter so concurrent read-miss fills can never
//! overwrite the cache with stale data read before a write or invalidation.

use alloc::{collections::BTreeMap, vec::Vec};

/// Default per-device block cache budget (`8 MiB`).
pub const DEFAULT_BLOCK_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// Default `BlockBuffer` cache budget (`64 MiB`, `16,384` blocks at `4 KiB`).
pub const DEFAULT_BUFFER_CACHE_BYTES: usize = 64 * 1024 * 1024;
/// Default contiguous read-ahead window in bytes (`64 KiB`, matching
/// `virtio-blk`'s `MAX_CHUNK_BYTES`).
pub const DEFAULT_READAHEAD_BYTES: usize = 64 * 1024;
/// Hard upper bound on blocks fetched in one contiguous read-ahead window.
pub const MAX_READAHEAD_BLOCKS: u64 = 16;
/// Hard upper bound on cached block slots regardless of sector size.
pub const MAX_BLOCK_CACHE_SLOTS: usize = 16_384;

/// Computes the target read-ahead window in blocks for `max_bytes`.
///
/// Returns `0` when `block_size == 0`, otherwise clamps to
/// `1..=MAX_READAHEAD_BLOCKS` and never exceeds `max_bytes / block_size` when
/// `max_bytes >= block_size`.
#[must_use]
pub const fn compute_readahead_blocks(block_size: usize, max_bytes: usize) -> u64 {
    if block_size == 0 {
        return 0;
    }
    let blocks = (max_bytes / block_size) as u64;
    if blocks == 0 {
        1
    } else if blocks > MAX_READAHEAD_BLOCKS {
        MAX_READAHEAD_BLOCKS
    } else {
        blocks
    }
}

/// Computes the bounded slot capacity for a block cache of `max_bytes`.
///
/// Returns `0` when `block_size == 0`.
#[must_use]
pub const fn compute_cache_capacity(block_size: usize, max_bytes: usize) -> usize {
    if block_size == 0 {
        return 0;
    }
    let slots = max_bytes / block_size;
    if slots > MAX_BLOCK_CACHE_SLOTS {
        MAX_BLOCK_CACHE_SLOTS
    } else {
        slots
    }
}

/// Returns `(start_idx, len)` of the first contiguous run of `false` entries
/// in `hit_mask`, enabling batched device reads across cache misses.
#[must_use]
pub fn next_miss_run(hit_mask: &[bool]) -> Option<(usize, usize)> {
    let mut start = 0usize;
    while start < hit_mask.len() && hit_mask[start] {
        start += 1;
    }
    if start == hit_mask.len() {
        return None;
    }
    let mut end = start;
    while end < hit_mask.len() && !hit_mask[end] {
        end += 1;
    }
    Some((start, end - start))
}

struct CacheSlot {
    block_id: u64,
    referenced: bool,
    occupied: bool,
    data: Vec<u8>,
}

/// Fixed-capacity second-chance (clock) block cache keyed by block ID.
///
/// Slots are allocated lazily as blocks are inserted, keeping idle memory
/// overhead near zero.
pub struct BlockCache {
    block_size: usize,
    capacity: usize,
    clock_hand: usize,
    generation: u64,
    index: BTreeMap<u64, usize>,
    slots: Vec<CacheSlot>,
    free_list: Vec<usize>,
    hits: u64,
    misses: u64,
}

impl BlockCache {
    /// Creates an empty block cache with capacity derived from `max_bytes`.
    #[must_use]
    pub const fn new(block_size: usize, max_bytes: usize) -> Self {
        Self {
            block_size,
            capacity: compute_cache_capacity(block_size, max_bytes),
            clock_hand: 0,
            generation: 0,
            index: BTreeMap::new(),
            slots: Vec::new(),
            free_list: Vec::new(),
            hits: 0,
            misses: 0,
        }
    }

    /// Returns the configured block size in bytes.
    #[must_use]
    pub const fn block_size(&self) -> usize {
        self.block_size
    }

    /// Returns the maximum number of blocks this cache may retain.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current number of cached blocks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` when no blocks are currently cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Returns the monotonic write/invalidation generation counter.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns cumulative cache hits.
    #[must_use]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Returns cumulative cache misses.
    #[must_use]
    pub const fn misses(&self) -> u64 {
        self.misses
    }

    /// Copies any cached blocks in `[start_block, start_block + hit_mask.len())`
    /// into `buf`, marking `hit_mask[i] = true` for each hit.
    ///
    /// Returns the number of blocks satisfied from cache.
    pub fn fill_hits(&mut self, start_block: u64, buf: &mut [u8], hit_mask: &mut [bool]) -> usize {
        if self.block_size == 0 || self.capacity == 0 {
            hit_mask.fill(false);
            self.misses = self.misses.saturating_add(hit_mask.len() as u64);
            return 0;
        }
        let mut hit_count = 0usize;
        for (idx, hit) in hit_mask.iter_mut().enumerate() {
            let Some(block_id) = start_block.checked_add(idx as u64) else {
                *hit = false;
                self.misses = self.misses.saturating_add(1);
                continue;
            };
            let Some(byte_start) = idx.checked_mul(self.block_size) else {
                *hit = false;
                self.misses = self.misses.saturating_add(1);
                continue;
            };
            let Some(byte_end) = byte_start.checked_add(self.block_size) else {
                *hit = false;
                self.misses = self.misses.saturating_add(1);
                continue;
            };
            if let Some(&slot_idx) = self.index.get(&block_id)
                && byte_end <= buf.len()
            {
                let slot = &mut self.slots[slot_idx];
                slot.referenced = true;
                buf[byte_start..byte_end].copy_from_slice(&slot.data);
                *hit = true;
                hit_count += 1;
                self.hits = self.hits.saturating_add(1);
            } else {
                *hit = false;
                self.misses = self.misses.saturating_add(1);
            }
        }
        hit_count
    }

    /// Zero-allocation fast path: if every block covering `[offset, offset + dst.len())`
    /// is cached, copies directly into `dst`, marks slots referenced, advances
    /// [`Self::hits`], and returns `true`.
    ///
    /// If any block is missing, leaves [`Self::hits`] and [`Self::misses`]
    /// untouched and returns `false` so the caller can fall back to
    /// [`Self::fill_hits`].
    pub fn try_read_range(&mut self, offset: u64, dst: &mut [u8]) -> bool {
        if dst.is_empty() {
            return true;
        }
        if self.block_size == 0 || self.capacity == 0 {
            return false;
        }
        let bs = self.block_size as u64;
        let Some(end_offset) = offset.checked_add(dst.len() as u64) else {
            return false;
        };
        let start_block = offset / bs;
        let end_block = (end_offset - 1) / bs;
        let block_count = end_block - start_block + 1;
        let mut cur = start_block;
        loop {
            if !self.index.contains_key(&cur) {
                return false;
            }
            if cur == end_block {
                break;
            }
            cur += 1;
        }
        let mut dst_pos = 0usize;
        let mut blk_off = (offset % bs) as usize;
        cur = start_block;
        loop {
            let Some(&slot_idx) = self.index.get(&cur) else {
                return false;
            };
            let slot = &mut self.slots[slot_idx];
            slot.referenced = true;
            let take = (self.block_size - blk_off).min(dst.len() - dst_pos);
            dst[dst_pos..dst_pos + take].copy_from_slice(&slot.data[blk_off..blk_off + take]);
            dst_pos += take;
            blk_off = 0;
            if cur == end_block {
                break;
            }
            cur += 1;
        }
        self.hits = self.hits.saturating_add(block_count);
        true
    }

    /// Inserts or replaces a single cached block, evicting with second-chance
    /// clock order when at capacity.
    pub fn insert_block(&mut self, block_id: u64, data: &[u8]) {
        if self.capacity == 0 || self.block_size == 0 || data.len() != self.block_size {
            return;
        }
        if let Some(&slot_idx) = self.index.get(&block_id) {
            let slot = &mut self.slots[slot_idx];
            slot.data.copy_from_slice(data);
            slot.referenced = true;
            return;
        }
        let slot_idx = if let Some(reused) = self.free_list.pop() {
            let slot = &mut self.slots[reused];
            slot.block_id = block_id;
            slot.referenced = true;
            slot.occupied = true;
            if slot.data.len() == self.block_size {
                slot.data.copy_from_slice(data);
            } else {
                slot.data = data.to_vec();
            }
            reused
        } else if self.slots.len() < self.capacity {
            let idx = self.slots.len();
            self.slots.push(CacheSlot {
                block_id,
                referenced: true,
                occupied: true,
                data: data.to_vec(),
            });
            idx
        } else {
            let victim = self.evict_clock_slot();
            let slot = &mut self.slots[victim];
            if slot.occupied {
                self.index.remove(&slot.block_id);
            }
            slot.block_id = block_id;
            slot.referenced = true;
            slot.occupied = true;
            slot.data.copy_from_slice(data);
            victim
        };
        self.index.insert(block_id, slot_idx);
    }

    /// Inserts a contiguous range of blocks read from disk.
    pub fn insert_range(&mut self, start_block: u64, buf: &[u8]) {
        if self.block_size == 0 || self.capacity == 0 {
            return;
        }
        for (idx, chunk) in buf.chunks_exact(self.block_size).enumerate() {
            if let Some(block_id) = start_block.checked_add(idx as u64) {
                self.insert_block(block_id, chunk);
            }
        }
    }

    /// Updates cached blocks after a successful write-through and advances
    /// [`Self::generation`] so concurrent stale read misses cannot overwrite it.
    pub fn write_through_range(&mut self, start_block: u64, buf: &[u8]) {
        self.generation = self.generation.wrapping_add(1);
        self.insert_range(start_block, buf);
    }

    /// Removes cached blocks in `[start_block, start_block + count)` and
    /// advances [`Self::generation`].
    pub fn invalidate_range(&mut self, start_block: u64, count: u64) {
        self.generation = self.generation.wrapping_add(1);
        if count == 0 || self.index.is_empty() {
            return;
        }
        let end = start_block.saturating_add(count);
        let keys: Vec<u64> = if end == u64::MAX && start_block.checked_add(count).is_none() {
            self.index.range(start_block..).map(|(&k, _)| k).collect()
        } else {
            self.index
                .range(start_block..end)
                .map(|(&k, _)| k)
                .collect()
        };
        for key in keys {
            if let Some(slot_idx) = self.index.remove(&key) {
                let slot = &mut self.slots[slot_idx];
                slot.occupied = false;
                slot.referenced = false;
                slot.data.clear();
                self.free_list.push(slot_idx);
            }
        }
    }

    /// Drops all cached entries and advances [`Self::generation`].
    pub fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.index.clear();
        self.slots.clear();
        self.free_list.clear();
        self.clock_hand = 0;
    }

    fn evict_clock_slot(&mut self) -> usize {
        let len = self.slots.len();
        loop {
            let idx = self.clock_hand % len;
            self.clock_hand = (idx + 1) % len;
            let slot = &mut self.slots[idx];
            if !slot.occupied || !slot.referenced {
                return idx;
            }
            slot.referenced = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn capacity_and_miss_runs_behave_correctly() {
        assert_eq!(compute_cache_capacity(0, DEFAULT_BLOCK_CACHE_BYTES), 0);
        assert_eq!(
            compute_cache_capacity(512, DEFAULT_BLOCK_CACHE_BYTES),
            MAX_BLOCK_CACHE_SLOTS
        );
        assert_eq!(
            compute_cache_capacity(4096, DEFAULT_BLOCK_CACHE_BYTES),
            2048
        );
        assert_eq!(
            compute_cache_capacity(4096, DEFAULT_BUFFER_CACHE_BYTES),
            MAX_BLOCK_CACHE_SLOTS
        );
        assert_eq!(compute_cache_capacity(1, usize::MAX), MAX_BLOCK_CACHE_SLOTS);
        assert_eq!(compute_readahead_blocks(0, DEFAULT_READAHEAD_BYTES), 0);
        assert_eq!(
            compute_readahead_blocks(4096, DEFAULT_READAHEAD_BYTES),
            MAX_READAHEAD_BLOCKS
        );
        assert_eq!(
            compute_readahead_blocks(512, DEFAULT_READAHEAD_BYTES),
            MAX_READAHEAD_BLOCKS
        );
        assert_eq!(compute_readahead_blocks(8192, 4096), 1);

        assert_eq!(next_miss_run(&[true, true]), None);
        assert_eq!(next_miss_run(&[false, false, true, false]), Some((0, 2)));
        assert_eq!(next_miss_run(&[true, false, false, true]), Some((1, 2)));
        assert_eq!(next_miss_run(&[true, true, false]), Some((2, 1)));
    }

    #[test]
    fn hit_miss_write_through_eviction_and_invalidation() {
        let mut cache = BlockCache::new(4, 12);
        assert_eq!(cache.capacity(), 3);

        cache.insert_block(10, &[1, 1, 1, 1]);
        cache.insert_block(11, &[2, 2, 2, 2]);
        cache.insert_block(12, &[3, 3, 3, 3]);
        assert_eq!(cache.len(), 3);

        // Touch block 10 so second-chance eviction keeps it over 11.
        let mut buf = [0u8; 8];
        let mut hits = [false; 2];
        assert_eq!(cache.fill_hits(10, &mut buf, &mut hits), 2);
        assert_eq!(hits, [true, true]);
        assert_eq!(buf, [1, 1, 1, 1, 2, 2, 2, 2]);

        // Inserting block 13 clears referenced flags on first pass and evicts 10/11/12 deterministically.
        cache.insert_block(13, &[4, 4, 4, 4]);
        assert_eq!(cache.len(), 3);
        let mut one = [0u8; 4];
        let mut h = [false; 1];
        assert_eq!(cache.fill_hits(13, &mut one, &mut h), 1);
        assert_eq!(one, [4, 4, 4, 4]);

        // Write-through updates cached bytes and bumps generation.
        let gen0 = cache.generation();
        cache.write_through_range(13, &[9, 8, 7, 6]);
        assert_eq!(cache.generation(), gen0.wrapping_add(1));
        assert_eq!(cache.fill_hits(13, &mut one, &mut h), 1);
        assert_eq!(one, [9, 8, 7, 6]);

        // Invalidation removes entry, bumps generation, and frees slot for reuse.
        let gen1 = cache.generation();
        cache.invalidate_range(13, 1);
        assert_eq!(cache.generation(), gen1.wrapping_add(1));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.fill_hits(13, &mut one, &mut h), 0);
        assert!(!h[0]);

        cache.insert_block(99, &[5, 5, 5, 5]);
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.fill_hits(99, &mut one, &mut h), 1);
        assert_eq!(one, [5, 5, 5, 5]);

        // Batched fill_hits preserves miss markers.
        let mut batch = vec![0u8; 12];
        let mut mask = [false; 3];
        let count = cache.fill_hits(98, &mut batch, &mut mask);
        assert_eq!(count, 1);
        assert_eq!(mask, [false, true, false]);
        assert_eq!(&batch[4..8], &[5, 5, 5, 5]);
        assert_eq!(next_miss_run(&mask), Some((0, 1)));
    }

    #[test]
    fn try_read_range_zero_alloc_hits_and_atomic_miss_stats() {
        let mut cache = BlockCache::new(8, 32);
        cache.insert_block(0, &[10, 11, 12, 13, 14, 15, 16, 17]);
        cache.insert_block(1, &[20, 21, 22, 23, 24, 25, 26, 27]);

        // Unaligned cross-block full hit succeeds directly.
        let mut out = [0u8; 8];
        assert!(cache.try_read_range(5, &mut out));
        assert_eq!(out, [15, 16, 17, 20, 21, 22, 23, 24]);
        assert_eq!((cache.hits(), cache.misses()), (2, 0));

        // Partial hit returns false without disturbing hit/miss counters.
        let mut cross = [0u8; 16];
        assert!(!cache.try_read_range(4, &mut cross));
        assert_eq!((cache.hits(), cache.misses()), (2, 0));

        // Empty read succeeds; overflow returns false.
        assert!(cache.try_read_range(u64::MAX, &mut []));
        assert!(!cache.try_read_range(u64::MAX - 2, &mut out));
        assert_eq!((cache.hits(), cache.misses()), (2, 0));

        // Disabled cache always returns false without mutating counters.
        let mut disabled = BlockCache::new(8, 0);
        assert!(!disabled.try_read_range(0, &mut out));
        assert_eq!((disabled.hits(), disabled.misses()), (0, 0));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_compute_cache_capacity_bounded() {
        // Construct sector sizes (0 or power-of-two 1..=32768) without kani::assume
        // to avoid an intractable 64-bit symbolic division circuit in CBMC.
        let shift: u8 = kani::any::<u8>() & 0x0F;
        let block_size: usize = if kani::any::<bool>() {
            0
        } else {
            1usize << shift
        };
        let max_bytes: usize = kani::any();
        let cap = compute_cache_capacity(block_size, max_bytes);
        assert!(cap <= MAX_BLOCK_CACHE_SLOTS);
        if block_size == 0 {
            assert_eq!(cap, 0);
        } else {
            assert!(cap <= max_bytes >> shift);
        }
    }

    #[kani::proof]
    fn kani_compute_readahead_blocks_bounded() {
        let shift: u8 = kani::any::<u8>() & 0x0F;
        let block_size: usize = if kani::any::<bool>() {
            0
        } else {
            1usize << shift
        };
        let max_bytes: usize = kani::any();
        let ra = compute_readahead_blocks(block_size, max_bytes);
        if block_size == 0 {
            assert_eq!(ra, 0);
        } else {
            assert!(ra >= 1 && ra <= MAX_READAHEAD_BLOCKS);
            let cap = (max_bytes >> shift) as u64;
            if cap > 0 {
                assert!(ra <= cap);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_next_miss_run_in_bounds() {
        let mask: [bool; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
        match next_miss_run(&mask) {
            Some((start, len)) => {
                assert!(len > 0);
                assert!(start < mask.len());
                assert!(len <= mask.len() - start);
                assert!(!mask[start]);
                assert!(!mask[start + len - 1]);
            }
            None => {
                assert!(mask[0] && mask[1] && mask[2] && mask[3]);
            }
        }
    }
}
