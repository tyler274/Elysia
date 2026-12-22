// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! NTFS `$Bitmap` cluster allocator with exact cluster conservation invariants.

use alloc::vec;
use alloc::vec::Vec;

use crate::NtfsError;
use crate::runlist::DataRun;

/// Fixed-size cluster allocation bitmap tracking exact `used + free == total` counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterBitmap {
    total_clusters: usize,
    bits: Vec<u8>,
    used: usize,
}

impl ClusterBitmap {
    /// Creates an empty bitmap covering `total_clusters` clusters.
    #[must_use]
    pub fn new(total_clusters: usize) -> Self {
        let byte_len = total_clusters.div_ceil(8);
        Self {
            total_clusters,
            bits: vec![0u8; byte_len],
            used: 0,
        }
    }

    /// Total number of clusters represented by this bitmap.
    #[must_use]
    pub const fn total_clusters(&self) -> usize {
        self.total_clusters
    }

    /// Number of currently allocated clusters.
    #[must_use]
    pub const fn used_count(&self) -> usize {
        self.used
    }

    /// Number of currently free clusters.
    #[must_use]
    pub const fn free_count(&self) -> usize {
        self.total_clusters - self.used
    }

    /// Returns whether `cluster` is currently allocated (`false` if out of bounds).
    #[must_use]
    pub fn is_allocated(&self, cluster: usize) -> bool {
        if cluster >= self.total_clusters {
            return false;
        }
        (self.bits[cluster / 8] & (1u8 << (cluster % 8))) != 0
    }

    fn set_bit(&mut self, cluster: usize, allocated: bool) {
        let mask = 1u8 << (cluster % 8);
        if allocated {
            self.bits[cluster / 8] |= mask;
        } else {
            self.bits[cluster / 8] &= !mask;
        }
    }

    /// Reserves an explicit cluster range, returning [`NtfsError::BitmapCorrupt`] on overlap.
    pub fn mark_allocated(&mut self, start: usize, len: usize) -> Result<(), NtfsError> {
        let end = start.checked_add(len).ok_or(NtfsError::Overflow)?;
        if end > self.total_clusters {
            return Err(NtfsError::NoSpace);
        }
        for c in start..end {
            if self.is_allocated(c) {
                return Err(NtfsError::BitmapCorrupt);
            }
        }
        for c in start..end {
            self.set_bit(c, true);
            self.used += 1;
        }
        Ok(())
    }

    /// Allocates a single contiguous run of `len` clusters.
    pub fn alloc_contiguous(&mut self, len: usize) -> Option<usize> {
        if len == 0 {
            return Some(0);
        }
        if len > self.free_count() {
            return None;
        }
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for c in 0..self.total_clusters {
            if !self.is_allocated(c) {
                if run_len == 0 {
                    run_start = c;
                }
                run_len += 1;
                if run_len == len {
                    for k in run_start..(run_start + len) {
                        self.set_bit(k, true);
                        self.used += 1;
                    }
                    return Some(run_start);
                }
            } else {
                run_len = 0;
            }
        }
        None
    }

    /// Allocates `len` clusters across one or more contiguous [`DataRun`] extents.
    pub fn alloc_runs(&mut self, len: usize) -> Result<Vec<DataRun>, NtfsError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > self.free_count() {
            return Err(NtfsError::NoSpace);
        }
        let mut runs = Vec::new();
        let mut remaining = len;
        let mut c = 0usize;
        while c < self.total_clusters && remaining > 0 {
            if self.is_allocated(c) {
                c += 1;
                continue;
            }
            let start = c;
            let mut run_len = 0usize;
            while c < self.total_clusters && !self.is_allocated(c) && run_len < remaining {
                self.set_bit(c, true);
                self.used += 1;
                run_len += 1;
                c += 1;
            }
            remaining -= run_len;
            runs.push(DataRun {
                lcn: Some(start as i64),
                length: run_len as u64,
            });
        }
        if remaining != 0 {
            return Err(NtfsError::NoSpace);
        }
        Ok(runs)
    }

    /// Frees a previously allocated cluster run, rejecting double-free or out-of-bounds ranges.
    pub fn free_run(&mut self, start: usize, len: usize) -> Result<(), NtfsError> {
        let end = start.checked_add(len).ok_or(NtfsError::Overflow)?;
        if end > self.total_clusters {
            return Err(NtfsError::BitmapCorrupt);
        }
        for c in start..end {
            if !self.is_allocated(c) {
                return Err(NtfsError::BitmapCorrupt);
            }
        }
        for c in start..end {
            self.set_bit(c, false);
            self.used -= 1;
        }
        Ok(())
    }

    /// Frees every non-sparse run inside `runs`.
    pub fn free_runs(&mut self, runs: &[DataRun]) -> Result<(), NtfsError> {
        for r in runs {
            if let Some(lcn) = r.lcn {
                if lcn < 0 {
                    return Err(NtfsError::InvalidRunlist);
                }
                self.free_run(lcn as usize, r.length as usize)?;
            }
        }
        Ok(())
    }

    /// Recomputes bit population count and verifies `popcount == self.used`.
    #[must_use]
    pub fn verify_conservation(&self) -> bool {
        let mut count = 0usize;
        for c in 0..self.total_clusters {
            if self.is_allocated(c) {
                count += 1;
            }
        }
        count == self.used && self.used <= self.total_clusters
    }
}
