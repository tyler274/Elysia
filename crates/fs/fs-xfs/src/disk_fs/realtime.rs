// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 51 Track 51C (DAB-3715, DAB-3707).
//! Classic little-endian XFS realtime volume bitmap and summary helpers
//! (`no_std`, zero `unsafe`).
//!
//! One bit covers an entire realtime extent. Each free run contributes once to
//! the summary matrix at its starting bitmap page. Allocation and free paths
//! update the summary incrementally instead of rescanning the full bitmap.
//!
//! Wiring into `DiskXfs` and `RootVolume` stays in Slice 8 (`DAB-3716`) once
//! the `disk_fs.rs` and `disk_fs/root.rs` core lands.

use alloc::vec;
use alloc::vec::Vec;

use crate::XfsError;
use crate::extent::Extent;
use crate::sb::{read_be_u32, read_be_u64};

/// Block size in bytes for classic realtime bitmap and summary pages.
pub(super) const RT_BLOCK_SIZE: usize = 4096;
/// Number of realtime-extent bits stored in a single 4096-byte bitmap block.
pub(super) const RT_BITS_PER_BLOCK: usize = 8 * RT_BLOCK_SIZE;
/// Hard bound on realtime bitmap blocks before allocating scratch buffers.
pub(super) const RT_MAX_BITMAP_BLOCKS: usize = 1024;
/// Maximum supported realtime extent width in filesystem blocks.
pub(super) const RT_MAX_EXTENT_WIDTH: usize = 4096;
/// Hard bound on realtime blocks staged by a single replacement.
pub(super) const RT_MAX_REPLACE_BLOCKS: usize = 4096;

/// Result of a full realtime bitmap scan (used on mount/verify and tests).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RtScan {
    pub(super) free: usize,
    pub(super) start: Option<usize>,
    pub(super) summary: Vec<u8>,
}

/// Computes the number of summary levels for a bitmap of `total` extents.
pub(super) fn summary_levels(total: usize) -> Result<usize, XfsError> {
    if total == 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let log = usize::try_from(total.ilog2()).map_err(|_| XfsError::Overflow)?;
    log.checked_add(1).ok_or(XfsError::Overflow)
}

/// Computes the block-aligned byte size of the realtime summary table.
pub(super) fn summary_size(total: usize) -> Result<usize, XfsError> {
    let levels = summary_levels(total)?;
    let bm_blocks = total.div_ceil(RT_BITS_PER_BLOCK);
    let raw = levels
        .checked_mul(bm_blocks)
        .and_then(|v| v.checked_mul(4))
        .ok_or(XfsError::Overflow)?;
    raw.checked_next_multiple_of(RT_BLOCK_SIZE)
        .ok_or(XfsError::Overflow)
}

#[inline]
fn bit_is_free(bitmap: &[u8], idx: usize) -> bool {
    bitmap
        .get(idx / 8)
        .is_some_and(|&byte| byte & (1 << (idx % 8)) != 0)
}

#[inline]
fn set_bit_free(bitmap: &mut [u8], idx: usize) {
    bitmap[idx / 8] |= 1 << (idx % 8);
}

#[inline]
fn clear_bit_free(bitmap: &mut [u8], idx: usize) {
    bitmap[idx / 8] &= !(1 << (idx % 8));
}

fn summary_cell_offset(
    bm_blocks: usize,
    run_len: usize,
    run_start: usize,
) -> Result<usize, XfsError> {
    if run_len == 0 || bm_blocks == 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let level = usize::try_from(run_len.ilog2()).map_err(|_| XfsError::Overflow)?;
    let page = run_start
        .checked_div(RT_BITS_PER_BLOCK)
        .ok_or(XfsError::InvalidGeometry)?;
    let idx = level
        .checked_mul(bm_blocks)
        .and_then(|v| v.checked_add(page))
        .ok_or(XfsError::Overflow)?;
    idx.checked_mul(4).ok_or(XfsError::Overflow)
}

fn summary_apply_delta(
    summary: &mut [u8],
    bm_blocks: usize,
    run_len: usize,
    run_start: usize,
    add: bool,
) -> Result<(), XfsError> {
    let off = summary_cell_offset(bm_blocks, run_len, run_start)?;
    let end = off.checked_add(4).ok_or(XfsError::Overflow)?;
    let cell = summary.get_mut(off..end).ok_or(XfsError::BufferTooShort)?;
    let old = u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]);
    let new = if add {
        old.checked_add(1).ok_or(XfsError::Overflow)?
    } else {
        old.checked_sub(1).ok_or(XfsError::ConservationViolation)?
    };
    cell.copy_from_slice(&new.to_le_bytes());
    Ok(())
}

/// Counts contiguous free (`1`) bits ending immediately before `pos`.
///
/// Steps whole `0xff` bytes whenever byte-aligned to avoid bit-by-bit scanning
/// across large free runs.
fn free_run_left(bitmap: &[u8], pos: usize) -> usize {
    let mut cur = pos;
    let mut count = 0usize;
    while cur > 0 && cur % 8 != 0 {
        if !bit_is_free(bitmap, cur - 1) {
            return count;
        }
        cur -= 1;
        count += 1;
    }
    while cur >= 8 && bitmap[cur / 8 - 1] == 0xff {
        cur -= 8;
        count += 8;
    }
    while cur > 0 {
        if !bit_is_free(bitmap, cur - 1) {
            break;
        }
        cur -= 1;
        count += 1;
    }
    count
}

/// Counts contiguous free (`1`) bits starting at `pos` up to `total`.
///
/// Steps whole `0xff` bytes whenever byte-aligned to avoid bit-by-bit scanning
/// across large free runs.
fn free_run_right(bitmap: &[u8], pos: usize, total: usize) -> usize {
    let mut cur = pos;
    let mut count = 0usize;
    while cur < total && cur % 8 != 0 {
        if !bit_is_free(bitmap, cur) {
            return count;
        }
        cur += 1;
        count += 1;
    }
    while let Some(next) = cur.checked_add(8) {
        if next > total || bitmap[cur / 8] != 0xff {
            break;
        }
        cur = next;
        count += 8;
    }
    while cur < total {
        if !bit_is_free(bitmap, cur) {
            break;
        }
        cur += 1;
        count += 1;
    }
    count
}

/// Full reference scan of a realtime bitmap and summary reconstruction.
pub(super) fn scan_bitmap(bitmap: &[u8], total: usize, needed: usize) -> Result<RtScan, XfsError> {
    let min_bytes = total.div_ceil(8);
    if bitmap.len() < min_bytes {
        return Err(XfsError::BufferTooShort);
    }
    let bm_blocks = total.div_ceil(RT_BITS_PER_BLOCK);
    let mut scan = RtScan {
        free: 0,
        start: (needed == 0).then_some(0),
        summary: vec![0u8; summary_size(total)?],
    };
    let mut i = 0usize;
    while i < total {
        if !bit_is_free(bitmap, i) {
            i += 1;
            continue;
        }
        let first = i;
        let run = free_run_right(bitmap, first, total);
        if run >= needed && scan.start.is_none() {
            scan.start = Some(first);
        }
        scan.free = scan.free.checked_add(run).ok_or(XfsError::Overflow)?;
        summary_apply_delta(&mut scan.summary, bm_blocks, run, first, true)?;
        i = first.checked_add(run).ok_or(XfsError::Overflow)?;
    }
    Ok(scan)
}

/// Validated geometry of a classic XFS realtime volume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RtGeometry {
    pub(super) total: usize,
    pub(super) width: usize,
}

impl RtGeometry {
    /// Parses and validates realtime geometry fields from a raw superblock.
    pub(super) fn parse(sb: &[u8]) -> Result<Self, XfsError> {
        if sb.len() < 126 {
            return Err(XfsError::BufferTooShort);
        }
        let rblocks = read_be_u64(sb, 16);
        let total = usize::try_from(read_be_u64(sb, 24)).map_err(|_| XfsError::Overflow)?;
        let width = usize::try_from(read_be_u32(sb, 80)).map_err(|_| XfsError::Overflow)?;
        let rbmblocks = read_be_u32(sb, 92);
        let rextslog = sb[125];
        if !(1..=RT_MAX_BITMAP_BLOCKS * RT_BITS_PER_BLOCK).contains(&total)
            || !(1..=RT_MAX_EXTENT_WIDTH).contains(&width)
        {
            return Err(XfsError::UnsupportedVersion);
        }
        let width_u64 = u64::try_from(width).map_err(|_| XfsError::Overflow)?;
        let total_u64 = u64::try_from(total).map_err(|_| XfsError::Overflow)?;
        let expected_rbm =
            u32::try_from(total.div_ceil(RT_BITS_PER_BLOCK)).map_err(|_| XfsError::Overflow)?;
        let expected_log = u8::try_from(total.ilog2()).map_err(|_| XfsError::Overflow)?;
        if !rblocks.is_multiple_of(width_u64)
            || rblocks.checked_div(width_u64) != Some(total_u64)
            || rbmblocks != expected_rbm
            || rextslog != expected_log
        {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(Self { total, width })
    }

    /// Computes `(extents_needed, total_blocks)` for `byte_len` with checked math.
    pub(super) fn extents_needed(&self, byte_len: usize) -> Result<(usize, usize), XfsError> {
        let ext_bytes = self
            .width
            .checked_mul(RT_BLOCK_SIZE)
            .ok_or(XfsError::Overflow)?;
        let needed = byte_len.div_ceil(ext_bytes);
        let blocks = needed.checked_mul(self.width).ok_or(XfsError::Overflow)?;
        if blocks > RT_MAX_REPLACE_BLOCKS {
            return Err(XfsError::NoSpace);
        }
        Ok((needed, blocks))
    }

    /// Computes the byte offset on the realtime device for `first_ext`.
    pub(super) fn extent_byte_offset(&self, first_ext: usize) -> Result<u64, XfsError> {
        let first_u64 = u64::try_from(first_ext).map_err(|_| XfsError::Overflow)?;
        let width_u64 = u64::try_from(self.width).map_err(|_| XfsError::Overflow)?;
        first_u64
            .checked_mul(width_u64)
            .and_then(|blk| blk.checked_mul(RT_BLOCK_SIZE as u64))
            .ok_or(XfsError::Overflow)
    }

    /// Checks whether `e` continues or starts an integral realtime extent run.
    ///
    /// A logical realtime extent may contain adjacent written and unwritten
    /// mappings; their physical ranges must still cover integral extents.
    fn aligned(&self, e: &Extent, next: u64, logical: u64) -> bool {
        let width = self.width as u64;
        if next.is_multiple_of(width) {
            e.start_block.is_multiple_of(width)
                && e.start_off.is_multiple_of(width)
                && e.start_off >= logical
        } else {
            e.start_block == next && e.start_off == logical
        }
    }

    /// Releases the integral realtime extents covered by `exts` into `bitmap`.
    ///
    /// All arithmetic is checked against wraparound and out-of-bounds access.
    /// On any error, `bitmap` is rolled back to its exact original contents.
    pub(super) fn release(&self, bitmap: &mut [u8], exts: &[Extent]) -> Result<(), XfsError> {
        if self.width == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        if bitmap.len() < self.total.div_ceil(8) {
            return Err(XfsError::BufferTooShort);
        }
        let width = u64::try_from(self.width).map_err(|_| XfsError::Overflow)?;
        let total_blocks = u64::try_from(self.total)
            .ok()
            .and_then(|t| t.checked_mul(width))
            .ok_or(XfsError::Overflow)?;

        let mut next = 0u64;
        let mut logical = 0u64;
        let mut applied_end = 0usize;

        let rollback = |bm: &mut [u8], upto: usize| {
            for prev in &exts[..upto] {
                let Some(end) = prev.start_block.checked_add(u64::from(prev.block_count)) else {
                    continue;
                };
                let start_ext = usize::try_from(prev.start_block / width).unwrap_or(0);
                let end_ext = usize::try_from(end / width).unwrap_or(0);
                for idx in start_ext..end_ext {
                    if idx < self.total {
                        clear_bit_free(bm, idx);
                    }
                }
            }
        };

        for (i, e) in exts.iter().enumerate() {
            if e.block_count == 0 {
                rollback(bitmap, applied_end);
                return Err(XfsError::InvalidGeometry);
            }
            if !self.aligned(e, next, logical) {
                rollback(bitmap, applied_end);
                return Err(XfsError::UnsupportedVersion);
            }
            let Some(new_next) = e.start_block.checked_add(u64::from(e.block_count)) else {
                rollback(bitmap, applied_end);
                return Err(XfsError::Overflow);
            };
            let Some(new_logical) = e.start_off.checked_add(u64::from(e.block_count)) else {
                rollback(bitmap, applied_end);
                return Err(XfsError::Overflow);
            };
            if new_next > total_blocks {
                rollback(bitmap, applied_end);
                return Err(XfsError::InvalidGeometry);
            }
            let start_ext = match usize::try_from(e.start_block / width) {
                Ok(v) => v,
                Err(_) => {
                    rollback(bitmap, applied_end);
                    return Err(XfsError::Overflow);
                }
            };
            let end_ext = match usize::try_from(new_next / width) {
                Ok(v) => v,
                Err(_) => {
                    rollback(bitmap, applied_end);
                    return Err(XfsError::Overflow);
                }
            };
            for idx in start_ext..end_ext {
                if bit_is_free(bitmap, idx) {
                    for clear_idx in start_ext..idx {
                        clear_bit_free(bitmap, clear_idx);
                    }
                    rollback(bitmap, applied_end);
                    return Err(XfsError::ExtentOverlap);
                }
                set_bit_free(bitmap, idx);
            }
            next = new_next;
            logical = new_logical;
            applied_end = i + 1;
        }
        if !next.is_multiple_of(width) {
            rollback(bitmap, applied_end);
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }
}

/// Realtime allocation pool maintaining bitmap, summary, and free count
/// incrementally without rescanning the full bitmap on each mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RtPool {
    geom: RtGeometry,
    bitmap: Vec<u8>,
    summary: Vec<u8>,
    free_extents: u64,
}

impl RtPool {
    /// Builds a validated pool from on-disk bitmap, summary, and free count.
    pub(super) fn from_parts(
        geom: RtGeometry,
        bitmap: Vec<u8>,
        summary: Vec<u8>,
        free_extents: u64,
    ) -> Result<Self, XfsError> {
        let min_bm = geom.total.div_ceil(8);
        let expected_sum = summary_size(geom.total)?;
        if bitmap.len() < min_bm || summary.len() != expected_sum {
            return Err(XfsError::InvalidGeometry);
        }
        let scan = scan_bitmap(&bitmap, geom.total, 0)?;
        let free_u64 = u64::try_from(scan.free).map_err(|_| XfsError::Overflow)?;
        if free_u64 != free_extents || scan.summary != summary {
            return Err(XfsError::ConservationViolation);
        }
        Ok(Self {
            geom,
            bitmap,
            summary,
            free_extents,
        })
    }

    /// Returns the number of free realtime extents tracked by the pool.
    #[must_use]
    pub(super) const fn free_extents(&self) -> u64 {
        self.free_extents
    }

    /// Borrows the current realtime bitmap bytes.
    #[must_use]
    pub(super) fn bitmap(&self) -> &[u8] {
        &self.bitmap
    }

    /// Borrows the current realtime summary bytes.
    #[must_use]
    pub(super) fn summary(&self) -> &[u8] {
        &self.summary
    }

    /// Finds the starting extent of a free run of at least `needed` extents
    /// by consulting the summary matrix before inspecting bitmap pages.
    pub(super) fn find_free_run(&self, needed: usize) -> Result<Option<usize>, XfsError> {
        if needed == 0 {
            return Ok(Some(0));
        }
        if needed > self.geom.total {
            return Ok(None);
        }
        let bm_blocks = self.geom.total.div_ceil(RT_BITS_PER_BLOCK);
        let levels = summary_levels(self.geom.total)?;
        let min_level = usize::try_from(needed.ilog2()).map_err(|_| XfsError::Overflow)?;
        for level in min_level..levels {
            for page in 0..bm_blocks {
                let idx = level
                    .checked_mul(bm_blocks)
                    .and_then(|v| v.checked_add(page))
                    .ok_or(XfsError::Overflow)?;
                let off = idx.checked_mul(4).ok_or(XfsError::Overflow)?;
                let end = off.checked_add(4).ok_or(XfsError::Overflow)?;
                let cell = self.summary.get(off..end).ok_or(XfsError::BufferTooShort)?;
                if u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]) == 0 {
                    continue;
                }
                let page_start = page
                    .checked_mul(RT_BITS_PER_BLOCK)
                    .ok_or(XfsError::Overflow)?;
                let page_end = page_start
                    .checked_add(RT_BITS_PER_BLOCK)
                    .ok_or(XfsError::Overflow)?
                    .min(self.geom.total);
                let mut i = page_start;
                // Skip the tail of any free run that started on the previous page.
                if i > 0 && bit_is_free(&self.bitmap, i - 1) {
                    i = i
                        .checked_add(free_run_right(&self.bitmap, i, page_end))
                        .ok_or(XfsError::Overflow)?;
                }
                while i < page_end {
                    if !bit_is_free(&self.bitmap, i) {
                        i += 1;
                        continue;
                    }
                    let run = free_run_right(&self.bitmap, i, self.geom.total);
                    if run >= needed {
                        return Ok(Some(i));
                    }
                    i = i.checked_add(run).ok_or(XfsError::Overflow)?;
                }
            }
        }
        Ok(None)
    }

    /// Marks `[start, start + count)` allocated and updates the summary in place.
    ///
    /// Leaves bitmap, summary, and free count unchanged on any error.
    pub(super) fn allocate_run(&mut self, start: usize, count: usize) -> Result<(), XfsError> {
        if count == 0 {
            return Ok(());
        }
        let end = start.checked_add(count).ok_or(XfsError::Overflow)?;
        if end > self.geom.total {
            return Err(XfsError::InvalidGeometry);
        }
        let count_u64 = u64::try_from(count).map_err(|_| XfsError::Overflow)?;
        let new_free = self
            .free_extents
            .checked_sub(count_u64)
            .ok_or(XfsError::ConservationViolation)?;
        for idx in start..end {
            if !bit_is_free(&self.bitmap, idx) {
                return Err(XfsError::ExtentOverlap);
            }
        }

        let bm_blocks = self.geom.total.div_ceil(RT_BITS_PER_BLOCK);
        let left = free_run_left(&self.bitmap, start);
        let right = free_run_right(&self.bitmap, end, self.geom.total);
        let old_start = start.checked_sub(left).ok_or(XfsError::Overflow)?;
        let old_len = left
            .checked_add(count)
            .and_then(|v| v.checked_add(right))
            .ok_or(XfsError::Overflow)?;

        summary_apply_delta(&mut self.summary, bm_blocks, old_len, old_start, false)?;
        if left > 0
            && let Err(e) = summary_apply_delta(&mut self.summary, bm_blocks, left, old_start, true)
        {
            let _ = summary_apply_delta(&mut self.summary, bm_blocks, old_len, old_start, true);
            return Err(e);
        }
        if right > 0
            && let Err(e) = summary_apply_delta(&mut self.summary, bm_blocks, right, end, true)
        {
            if left > 0 {
                let _ = summary_apply_delta(&mut self.summary, bm_blocks, left, old_start, false);
            }
            let _ = summary_apply_delta(&mut self.summary, bm_blocks, old_len, old_start, true);
            return Err(e);
        }
        for idx in start..end {
            clear_bit_free(&mut self.bitmap, idx);
        }
        self.free_extents = new_free;
        Ok(())
    }

    /// Marks `[start, start + count)` free and updates the summary in place.
    ///
    /// Leaves bitmap, summary, and free count unchanged on any error.
    pub(super) fn free_run(&mut self, start: usize, count: usize) -> Result<(), XfsError> {
        if count == 0 {
            return Ok(());
        }
        let end = start.checked_add(count).ok_or(XfsError::Overflow)?;
        if end > self.geom.total {
            return Err(XfsError::InvalidGeometry);
        }
        let count_u64 = u64::try_from(count).map_err(|_| XfsError::Overflow)?;
        let new_free = self
            .free_extents
            .checked_add(count_u64)
            .ok_or(XfsError::Overflow)?;
        for idx in start..end {
            if bit_is_free(&self.bitmap, idx) {
                return Err(XfsError::ExtentOverlap);
            }
        }

        let bm_blocks = self.geom.total.div_ceil(RT_BITS_PER_BLOCK);
        let left = free_run_left(&self.bitmap, start);
        let right = free_run_right(&self.bitmap, end, self.geom.total);
        let new_start = start.checked_sub(left).ok_or(XfsError::Overflow)?;
        let new_len = left
            .checked_add(count)
            .and_then(|v| v.checked_add(right))
            .ok_or(XfsError::Overflow)?;

        if left > 0 {
            summary_apply_delta(&mut self.summary, bm_blocks, left, new_start, false)?;
        }
        if right > 0
            && let Err(e) = summary_apply_delta(&mut self.summary, bm_blocks, right, end, false)
        {
            if left > 0 {
                let _ = summary_apply_delta(&mut self.summary, bm_blocks, left, new_start, true);
            }
            return Err(e);
        }
        if let Err(e) = summary_apply_delta(&mut self.summary, bm_blocks, new_len, new_start, true)
        {
            if right > 0 {
                let _ = summary_apply_delta(&mut self.summary, bm_blocks, right, end, true);
            }
            if left > 0 {
                let _ = summary_apply_delta(&mut self.summary, bm_blocks, left, new_start, true);
            }
            return Err(e);
        }
        for idx in start..end {
            set_bit_free(&mut self.bitmap, idx);
        }
        self.free_extents = new_free;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extent::ExtentState;

    #[test]
    fn run_spanning_two_bitmap_blocks_is_counted_once() {
        let n = RT_BITS_PER_BLOCK + 13;
        let mut bitmap = vec![0u8; RT_BLOCK_SIZE * 2];
        for i in RT_BITS_PER_BLOCK - 3..RT_BITS_PER_BLOCK + 5 {
            bitmap[i / 8] |= 1 << (i % 8);
        }
        bitmap[RT_BLOCK_SIZE + 1] = 0b1111_0011;
        let scan = scan_bitmap(&bitmap, n, 8).unwrap();
        assert_eq!(scan.start, Some(RT_BITS_PER_BLOCK - 3));
        assert_eq!(scan.free, 11);
        assert_eq!(scan.summary[(3 * 2) * 4], 1);
        assert_eq!(scan.summary[(2 + 1) * 4], 1);
        assert_eq!(scan.summary[4], 1);
        assert_eq!(
            scan.summary.iter().map(|&x| usize::from(x)).sum::<usize>(),
            3
        );
        assert_eq!(scan_bitmap(&bitmap, n, 9).unwrap().start, None);
    }

    #[test]
    fn summary_can_cross_a_block_boundary() {
        let b = vec![0xffu8; 64 * RT_BLOCK_SIZE];
        let scan = scan_bitmap(&b, b.len() * 8, 1).unwrap();
        assert_eq!(scan.summary.len(), 2 * RT_BLOCK_SIZE);
        assert_eq!(scan.summary[21 * 64 * 4], 1);
        assert_eq!(scan.free, 64 * RT_BITS_PER_BLOCK);
    }

    #[test]
    fn incremental_pool_matches_full_scan() {
        let total = 32;
        let geom = RtGeometry { total, width: 2 };
        let bitmap = vec![0xffu8; 4];
        let scan = scan_bitmap(&bitmap, total, 0).unwrap();
        let mut pool = RtPool::from_parts(geom, bitmap, scan.summary, total as u64).unwrap();

        let assert_matches_scan = |p: &RtPool| {
            let ref_scan = scan_bitmap(p.bitmap(), total, 0).unwrap();
            assert_eq!(p.free_extents(), ref_scan.free as u64);
            assert_eq!(p.summary(), ref_scan.summary.as_slice());
        };

        // Split middle.
        pool.allocate_run(10, 6).unwrap();
        assert_matches_scan(&pool);
        // Double-allocate rejected without mutating state.
        let before = pool.clone();
        assert_eq!(pool.allocate_run(12, 2), Err(XfsError::ExtentOverlap));
        assert_eq!(pool, before);
        // Merge left.
        pool.free_run(10, 2).unwrap();
        assert_matches_scan(&pool);
        // Merge right.
        pool.free_run(14, 2).unwrap();
        assert_matches_scan(&pool);
        // Merge both sides back to a single full run.
        pool.free_run(12, 2).unwrap();
        assert_matches_scan(&pool);
        // Double-free rejected without mutating state.
        let before = pool.clone();
        assert_eq!(pool.free_run(12, 2), Err(XfsError::ExtentOverlap));
        assert_eq!(pool, before);

        // Allocate across byte boundaries and verify find_free_run.
        pool.allocate_run(0, 9).unwrap();
        assert_matches_scan(&pool);
        assert_eq!(pool.find_free_run(23).unwrap(), Some(9));
        assert_eq!(pool.find_free_run(24).unwrap(), None);
        pool.allocate_run(9, 23).unwrap();
        assert_matches_scan(&pool);
        assert_eq!(pool.free_extents(), 0);
        assert_eq!(pool.find_free_run(1).unwrap(), None);
    }

    #[test]
    fn incremental_find_free_run_across_pages() {
        let total = RT_BITS_PER_BLOCK + 16;
        let geom = RtGeometry { total, width: 1 };
        let bitmap = vec![0u8; total.div_ceil(8)];
        let scan = scan_bitmap(&bitmap, total, 0).unwrap();
        let mut pool = RtPool::from_parts(geom, bitmap, scan.summary, 0).unwrap();
        pool.free_run(RT_BITS_PER_BLOCK - 3, 10).unwrap();
        assert_eq!(pool.find_free_run(8).unwrap(), Some(RT_BITS_PER_BLOCK - 3));
        assert_eq!(pool.find_free_run(11).unwrap(), None);
        let ref_scan = scan_bitmap(pool.bitmap(), total, 8).unwrap();
        assert_eq!(pool.summary(), ref_scan.summary.as_slice());
        assert_eq!(pool.free_extents(), ref_scan.free as u64);
    }

    #[test]
    fn release_tracks_partial_mappings_and_rejects_gaps_and_overflow() {
        let g = RtGeometry { total: 8, width: 2 };
        let first = Extent {
            start_block: 6,
            start_off: 0,
            block_count: 1,
            state: ExtentState::Normal,
        };
        let rest = Extent {
            start_block: 7,
            start_off: 1,
            block_count: 3,
            state: ExtentState::Unwritten,
        };
        let mut bits = [0u8; 1];
        assert_eq!(
            g.release(&mut bits, &[first]),
            Err(XfsError::UnsupportedVersion)
        );
        assert!(
            g.release(
                &mut bits,
                &[
                    first,
                    Extent {
                        start_block: 8,
                        ..rest
                    },
                ],
            )
            .is_err()
        );
        assert_eq!(bits, [0]);
        g.release(&mut bits, &[first, rest]).unwrap();
        assert_eq!(bits, [0b11000]);
        assert_eq!(
            g.release(&mut bits, &[first, rest]),
            Err(XfsError::ExtentOverlap)
        );
        // Rollback when a later full extent overlaps an earlier full extent.
        let mut fresh = [0u8; 1];
        let e1 = Extent {
            start_block: 0,
            start_off: 0,
            block_count: 2,
            state: ExtentState::Normal,
        };
        let e2 = Extent {
            start_block: 0,
            start_off: 2,
            block_count: 2,
            state: ExtentState::Normal,
        };
        assert_eq!(
            g.release(&mut fresh, &[e1, e2]),
            Err(XfsError::ExtentOverlap)
        );
        assert_eq!(fresh, [0]);
        // Wraparound on start_block + block_count and start_off + block_count.
        let wrap_blk = Extent {
            start_block: u64::MAX - 1,
            start_off: 0,
            block_count: 4,
            state: ExtentState::Normal,
        };
        assert_eq!(g.release(&mut fresh, &[wrap_blk]), Err(XfsError::Overflow));
        assert_eq!(fresh, [0]);
        let wrap_off = Extent {
            start_block: 0,
            start_off: u64::MAX - 1,
            block_count: 4,
            state: ExtentState::Normal,
        };
        assert_eq!(g.release(&mut fresh, &[wrap_off]), Err(XfsError::Overflow));
        assert_eq!(fresh, [0]);
        // Zero block_count rejected.
        let zero = Extent {
            start_block: 0,
            start_off: 0,
            block_count: 0,
            state: ExtentState::Normal,
        };
        assert_eq!(
            g.release(&mut fresh, &[zero]),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(fresh, [0]);
    }

    #[test]
    fn geometry_checks_page_count_and_extent_size() {
        let mut sb = [0u8; 512];
        sb[16..24].copy_from_slice(&((RT_BITS_PER_BLOCK as u64 + 1) * 2).to_be_bytes());
        sb[24..32].copy_from_slice(&(RT_BITS_PER_BLOCK as u64 + 1).to_be_bytes());
        sb[80..84].copy_from_slice(&2_u32.to_be_bytes());
        sb[92..96].copy_from_slice(&2_u32.to_be_bytes());
        sb[125] = 15;
        let g = RtGeometry::parse(&sb).unwrap();
        assert_eq!(g.total, RT_BITS_PER_BLOCK + 1);
        assert_eq!(g.extents_needed(0), Ok((0, 0)));
        assert_eq!(g.extents_needed(1), Ok((1, 2)));
        assert_eq!(g.extent_byte_offset(3), Ok(3 * 2 * RT_BLOCK_SIZE as u64));
        sb[95] = 1;
        assert!(RtGeometry::parse(&sb).is_err());
        sb[95] = 2;
        sb[83] = 0;
        assert!(RtGeometry::parse(&sb).is_err());
        assert_eq!(RtGeometry::parse(&sb[..32]), Err(XfsError::BufferTooShort));
        // Trailing partial realtime extent block is rejected (#8717).
        sb[16..24].copy_from_slice(&((RT_BITS_PER_BLOCK as u64 + 1) * 2 + 1).to_be_bytes());
        assert_eq!(RtGeometry::parse(&sb), Err(XfsError::UnsupportedVersion));
        // Direct zero-width construction fails closed in release (#8718).
        let zero_w = RtGeometry { total: 8, width: 0 };
        let mut bits = [0u8; 1];
        assert_eq!(
            zero_w.release(&mut bits, &[]),
            Err(XfsError::InvalidGeometry)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::extent::ExtentState;

    #[kani::proof]
    fn proof_rt_release_checked_no_wraparound() {
        let total_raw: usize = kani::any();
        let width_raw: usize = kani::any();
        let total = (total_raw % 8) + 1;
        let width = (width_raw % 4) + 1;
        let g = RtGeometry { total, width };
        let e = Extent {
            start_block: kani::any(),
            start_off: kani::any(),
            block_count: kani::any(),
            state: ExtentState::Normal,
        };
        let mut bits = [0u8; 1];
        let res = g.release(&mut bits, &[e]);
        match res {
            Ok(()) => {
                let end_blk = e.start_block.checked_add(u64::from(e.block_count));
                let end_off = e.start_off.checked_add(u64::from(e.block_count));
                assert!(end_blk.is_some());
                assert!(end_off.is_some());
                assert!(e.block_count > 0);
            }
            Err(_) => {
                assert_eq!(bits, [0u8]);
            }
        }
    }

    #[kani::proof]
    fn proof_rt_incremental_matches_scan() {
        let total = 8usize;
        let geom = RtGeometry { total, width: 1 };
        let init_byte: u8 = kani::any();
        let start_raw: usize = kani::any();
        let count_raw: usize = kani::any();
        let start = start_raw % total;
        let count = (count_raw % total) + 1;

        let bitmap = vec![init_byte];
        if let Ok(scan) = scan_bitmap(&bitmap, total, 0)
            && let Ok(mut pool) = RtPool::from_parts(geom, bitmap, scan.summary, scan.free as u64)
        {
            let before = pool.clone();
            let do_alloc: bool = kani::any();
            let res = if do_alloc {
                pool.allocate_run(start, count)
            } else {
                pool.free_run(start, count)
            };
            if res.is_ok() {
                let after = scan_bitmap(pool.bitmap(), total, 0).unwrap();
                assert_eq!(pool.free_extents(), after.free as u64);
                assert_eq!(pool.summary(), after.summary.as_slice());
            } else {
                assert_eq!(pool, before);
            }
        }
    }
}
