// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! exFAT FAT chain table (with cycle detection) and allocation bitmap with exact conservation.

use alloc::vec;
use alloc::vec::Vec;

use crate::ExfatError;

/// First valid data cluster index in exFAT.
pub const FIRST_DATA_CLUSTER: u32 = 2;
/// FAT entry indicating a free cluster.
pub const FAT_FREE: u32 = 0x0000_0000;
/// FAT entry indicating a defective cluster.
pub const FAT_BAD: u32 = 0xFFFF_FFF7;
/// FAT entry indicating end-of-chain.
pub const FAT_EOC: u32 = 0xFFFF_FFFF;

/// exFAT File Allocation Table supporting cycle-safe chain traversal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FatTable {
    cluster_count: u32,
    entries: Vec<u32>,
}

impl FatTable {
    /// Creates an initialized FAT covering `cluster_count` data clusters (`2..2+cluster_count`).
    #[must_use]
    pub fn new(cluster_count: u32) -> Self {
        let mut entries = vec![FAT_FREE; (cluster_count as usize) + 2];
        entries[0] = 0xFFFF_FFF8; // Media descriptor
        entries[1] = FAT_EOC;
        Self {
            cluster_count,
            entries,
        }
    }

    /// Reads the raw FAT entry for `cluster`.
    pub fn get(&self, cluster: u32) -> Result<u32, ExfatError> {
        let idx = self.validate_cluster(cluster)?;
        Ok(self.entries[idx])
    }

    /// Writes the raw FAT entry for `cluster`.
    pub fn set(&mut self, cluster: u32, value: u32) -> Result<(), ExfatError> {
        let idx = self.validate_cluster(cluster)?;
        self.entries[idx] = value;
        Ok(())
    }

    fn validate_cluster(&self, cluster: u32) -> Result<usize, ExfatError> {
        let limit = FIRST_DATA_CLUSTER
            .checked_add(self.cluster_count)
            .ok_or(ExfatError::Overflow)?;
        if cluster < FIRST_DATA_CLUSTER || cluster >= limit {
            return Err(ExfatError::InvalidFatChain);
        }
        Ok(cluster as usize)
    }

    /// Links a sequence of clusters into a FAT chain ending with [`FAT_EOC`].
    pub fn link_chain(&mut self, clusters: &[u32]) -> Result<(), ExfatError> {
        if clusters.is_empty() {
            return Ok(());
        }
        for pair in clusters.windows(2) {
            self.set(pair[0], pair[1])?;
        }
        self.set(*clusters.last().unwrap_or(&FIRST_DATA_CLUSTER), FAT_EOC)
    }

    /// Clears every cluster entry in `clusters` back to [`FAT_FREE`].
    pub fn clear_chain(&mut self, clusters: &[u32]) -> Result<(), ExfatError> {
        for &c in clusters {
            self.set(c, FAT_FREE)?;
        }
        Ok(())
    }

    /// Walks the FAT chain starting at `first_cluster`, rejecting cycles, `FREE`, `BAD`, and
    /// out-of-bounds links.
    pub fn walk_chain(&self, first_cluster: u32) -> Result<Vec<u32>, ExfatError> {
        let max_steps = self.cluster_count as usize;
        let mut visited = vec![false; max_steps];
        let mut chain = Vec::new();
        let mut cur = first_cluster;

        for _ in 0..=max_steps {
            let idx = self.validate_cluster(cur)?;
            let vis_idx = idx - (FIRST_DATA_CLUSTER as usize);
            if visited[vis_idx] {
                return Err(ExfatError::ChainCycle);
            }
            visited[vis_idx] = true;
            chain.push(cur);

            let next = self.entries[idx];
            if next >= 0xFFFF_FFF8 {
                return Ok(chain);
            }
            if next == FAT_FREE || next == FAT_BAD {
                return Err(ExfatError::InvalidFatChain);
            }
            cur = next;
        }
        Err(ExfatError::ChainCycle)
    }
}

/// exFAT Allocation Bitmap covering data clusters `2..2+cluster_count`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterBitmap {
    cluster_count: usize,
    bits: Vec<u8>,
    used: usize,
}

impl ClusterBitmap {
    /// Creates an empty allocation bitmap covering `cluster_count` data clusters.
    #[must_use]
    pub fn new(cluster_count: usize) -> Self {
        Self {
            cluster_count,
            bits: vec![0u8; cluster_count.div_ceil(8)],
            used: 0,
        }
    }

    /// Total number of data clusters.
    #[must_use]
    pub const fn cluster_count(&self) -> usize {
        self.cluster_count
    }

    /// Number of allocated clusters.
    #[must_use]
    pub const fn used_count(&self) -> usize {
        self.used
    }

    /// Number of free clusters.
    #[must_use]
    pub const fn free_count(&self) -> usize {
        self.cluster_count - self.used
    }

    /// Returns whether zero-based bitmap index `idx` (`cluster - 2`) is allocated.
    #[must_use]
    pub fn is_allocated_idx(&self, idx: usize) -> bool {
        if idx >= self.cluster_count {
            return false;
        }
        (self.bits[idx / 8] & (1u8 << (idx % 8))) != 0
    }

    fn set_bit(&mut self, idx: usize, allocated: bool) {
        let mask = 1u8 << (idx % 8);
        if allocated {
            self.bits[idx / 8] |= mask;
        } else {
            self.bits[idx / 8] &= !mask;
        }
    }

    /// Marks cluster `cluster` (2-based) as allocated, failing on double allocation.
    pub fn mark_cluster(&mut self, cluster: u32) -> Result<(), ExfatError> {
        if cluster < FIRST_DATA_CLUSTER {
            return Err(ExfatError::BitmapCorrupt);
        }
        let idx = (cluster - FIRST_DATA_CLUSTER) as usize;
        if idx >= self.cluster_count || self.is_allocated_idx(idx) {
            return Err(ExfatError::BitmapCorrupt);
        }
        self.set_bit(idx, true);
        self.used += 1;
        Ok(())
    }

    /// Attempts to allocate `count` contiguous clusters (enabling `NoFatChain`). Returns the
    /// starting 2-based cluster index.
    pub fn alloc_contiguous(&mut self, count: usize) -> Option<u32> {
        if count == 0 {
            return Some(FIRST_DATA_CLUSTER);
        }
        if count > self.free_count() {
            return None;
        }
        let mut start = 0usize;
        let mut run = 0usize;
        for i in 0..self.cluster_count {
            if !self.is_allocated_idx(i) {
                if run == 0 {
                    start = i;
                }
                run += 1;
                if run == count {
                    for k in start..(start + count) {
                        self.set_bit(k, true);
                        self.used += 1;
                    }
                    return Some((start as u32) + FIRST_DATA_CLUSTER);
                }
            } else {
                run = 0;
            }
        }
        None
    }

    /// Allocates `count` clusters (contiguous when possible, otherwise fragmented). Returns
    /// `(clusters, is_contiguous)`.
    pub fn alloc_any(&mut self, count: usize) -> Result<(Vec<u32>, bool), ExfatError> {
        if count == 0 {
            return Ok((Vec::new(), true));
        }
        if count > self.free_count() {
            return Err(ExfatError::NoSpace);
        }
        if let Some(start) = self.alloc_contiguous(count) {
            let clusters: Vec<u32> = (start..start + (count as u32)).collect();
            return Ok((clusters, true));
        }
        let mut clusters = Vec::with_capacity(count);
        for i in 0..self.cluster_count {
            if clusters.len() == count {
                break;
            }
            if !self.is_allocated_idx(i) {
                self.set_bit(i, true);
                self.used += 1;
                clusters.push((i as u32) + FIRST_DATA_CLUSTER);
            }
        }
        if clusters.len() != count {
            return Err(ExfatError::NoSpace);
        }
        Ok((clusters, false))
    }

    /// Frees a contiguous zero-based bitmap range.
    pub fn free_range(&mut self, start_cluster: u32, count: usize) -> Result<(), ExfatError> {
        if count == 0 {
            return Ok(());
        }
        if start_cluster < FIRST_DATA_CLUSTER {
            return Err(ExfatError::BitmapCorrupt);
        }
        let start_idx = (start_cluster - FIRST_DATA_CLUSTER) as usize;
        let end_idx = start_idx.checked_add(count).ok_or(ExfatError::Overflow)?;
        if end_idx > self.cluster_count {
            return Err(ExfatError::BitmapCorrupt);
        }
        for i in start_idx..end_idx {
            if !self.is_allocated_idx(i) {
                return Err(ExfatError::BitmapCorrupt);
            }
        }
        for i in start_idx..end_idx {
            self.set_bit(i, false);
            self.used -= 1;
        }
        Ok(())
    }

    /// Frees an arbitrary slice of 2-based cluster indices.
    pub fn free_clusters(&mut self, clusters: &[u32]) -> Result<(), ExfatError> {
        for &c in clusters {
            if c < FIRST_DATA_CLUSTER {
                return Err(ExfatError::BitmapCorrupt);
            }
            let idx = (c - FIRST_DATA_CLUSTER) as usize;
            if idx >= self.cluster_count || !self.is_allocated_idx(idx) {
                return Err(ExfatError::BitmapCorrupt);
            }
        }
        for &c in clusters {
            let idx = (c - FIRST_DATA_CLUSTER) as usize;
            self.set_bit(idx, false);
            self.used -= 1;
        }
        Ok(())
    }

    /// Verifies exact popcount conservation (`popcount == self.used <= self.cluster_count`).
    #[must_use]
    pub fn verify_conservation(&self) -> bool {
        let mut count = 0usize;
        for i in 0..self.cluster_count {
            if self.is_allocated_idx(i) {
                count += 1;
            }
        }
        count == self.used && self.used <= self.cluster_count
    }
}
