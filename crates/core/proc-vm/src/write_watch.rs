//! Clean-room `VirtualAlloc2` placeholder split/coalesce and `MEM_WRITE_WATCH`
//! dirty-page tracking (`DAB-1716`).

use alloc::vec;
use alloc::vec::Vec;

/// Page size used by `VirtualAlloc2` placeholders and `MEM_WRITE_WATCH` bitmaps.
pub const WIN_PAGE_SIZE: u64 = 4_096;
/// Maximum tracked regions in a single placeholder/watch table.
pub const MAX_PLACEHOLDER_REGIONS: usize = 512;
/// Maximum tracked pages per `MEM_WRITE_WATCH` bitmap (16 MiB window per watch).
pub const MAX_WRITE_WATCH_PAGES: usize = 4_096;

/// Region state matching `VirtualAlloc2` placeholder lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceholderState {
    /// Reserved placeholder awaiting split, coalesce, or commit.
    Placeholder,
    /// Committed backing mapping.
    Committed,
}

/// Errors returned by placeholder or write-watch operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteWatchError {
    /// Unaligned or zero-length range, or arithmetic overflow.
    InvalidRange,
    /// Split/coalesce target does not match an existing placeholder boundary.
    BoundaryMismatch,
    /// Table or bitmap capacity exceeded.
    LimitExceeded,
    /// Dirty-page index outside the watched region.
    OutOfBounds,
}

/// One page-aligned virtual memory region entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceholderRegion {
    /// Page-aligned inclusive start VA.
    pub base: u64,
    /// Page-aligned non-zero byte length.
    pub len: u64,
    /// Placeholder vs committed state.
    pub state: PlaceholderState,
}

/// Bounded `VirtualAlloc2` placeholder table supporting deterministic split & coalesce.
#[derive(Clone, Debug, Default)]
pub struct PlaceholderTable {
    regions: Vec<PlaceholderRegion>,
}

impl PlaceholderTable {
    /// Creates an empty placeholder table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves a new non-overlapping placeholder region.
    pub fn reserve_placeholder(&mut self, base: u64, len: u64) -> Result<(), WriteWatchError> {
        let end = validate_page_range(base, len)?;
        if self.regions.len() >= MAX_PLACEHOLDER_REGIONS {
            return Err(WriteWatchError::LimitExceeded);
        }
        if self.regions.iter().any(|r| {
            let r_end = r.base.saturating_add(r.len);
            base < r_end && r.base < end
        }) {
            return Err(WriteWatchError::BoundaryMismatch);
        }
        self.regions.push(PlaceholderRegion {
            base,
            len,
            state: PlaceholderState::Placeholder,
        });
        self.regions.sort_by_key(|r| r.base);
        Ok(())
    }

    /// Splits an existing placeholder at `split_va` into two adjacent placeholders.
    pub fn split_placeholder(&mut self, split_va: u64) -> Result<(), WriteWatchError> {
        if (split_va & (WIN_PAGE_SIZE - 1)) != 0 {
            return Err(WriteWatchError::InvalidRange);
        }
        if self.regions.len() >= MAX_PLACEHOLDER_REGIONS {
            return Err(WriteWatchError::LimitExceeded);
        }
        let idx = self
            .regions
            .iter()
            .position(|r| {
                r.state == PlaceholderState::Placeholder
                    && split_va > r.base
                    && split_va < r.base.saturating_add(r.len)
            })
            .ok_or(WriteWatchError::BoundaryMismatch)?;
        let r = self.regions[idx];
        let left_len = split_va - r.base;
        let right_len = r.len - left_len;
        self.regions[idx] = PlaceholderRegion {
            base: r.base,
            len: left_len,
            state: PlaceholderState::Placeholder,
        };
        self.regions.insert(
            idx + 1,
            PlaceholderRegion {
                base: split_va,
                len: right_len,
                state: PlaceholderState::Placeholder,
            },
        );
        Ok(())
    }

    /// Coalesces adjacent `Placeholder` regions covering `[base, base + len)`.
    pub fn coalesce_placeholders(&mut self, base: u64, len: u64) -> Result<(), WriteWatchError> {
        let end = validate_page_range(base, len)?;
        let start_idx = self
            .regions
            .iter()
            .position(|r| r.base == base && r.state == PlaceholderState::Placeholder)
            .ok_or(WriteWatchError::BoundaryMismatch)?;
        let mut cursor = base;
        let mut last_idx = start_idx;
        while last_idx < self.regions.len() {
            let r = self.regions[last_idx];
            if r.state != PlaceholderState::Placeholder || r.base != cursor {
                return Err(WriteWatchError::BoundaryMismatch);
            }
            cursor = cursor
                .checked_add(r.len)
                .ok_or(WriteWatchError::InvalidRange)?;
            if cursor == end {
                break;
            }
            if cursor > end {
                return Err(WriteWatchError::BoundaryMismatch);
            }
            last_idx += 1;
        }
        if cursor != end {
            return Err(WriteWatchError::BoundaryMismatch);
        }
        self.regions.drain(start_idx + 1..=last_idx);
        self.regions[start_idx].len = len;
        Ok(())
    }

    /// Returns a slice of current regions sorted by base address.
    #[must_use]
    pub fn regions(&self) -> &[PlaceholderRegion] {
        &self.regions
    }
}

/// Validates a non-empty 4 KiB-aligned range `[base, base + len)` without overflow.
pub const fn validate_page_range(base: u64, len: u64) -> Result<u64, WriteWatchError> {
    if len == 0 || (base & (WIN_PAGE_SIZE - 1)) != 0 || (len & (WIN_PAGE_SIZE - 1)) != 0 {
        return Err(WriteWatchError::InvalidRange);
    }
    match base.checked_add(len) {
        Some(end) => Ok(end),
        None => Err(WriteWatchError::InvalidRange),
    }
}

/// Bounded `MEM_WRITE_WATCH` dirty-page tracker backing `GetWriteWatch`.
#[derive(Clone, Debug)]
pub struct WriteWatchBitmap {
    base: u64,
    page_count: usize,
    dirty_words: Vec<u64>,
}

impl WriteWatchBitmap {
    /// Creates a clean write-watch tracker covering `[base, base + len)`.
    pub fn new(base: u64, len: u64) -> Result<Self, WriteWatchError> {
        let _end = validate_page_range(base, len)?;
        let pages =
            usize::try_from(len / WIN_PAGE_SIZE).map_err(|_| WriteWatchError::LimitExceeded)?;
        if pages > MAX_WRITE_WATCH_PAGES {
            return Err(WriteWatchError::LimitExceeded);
        }
        let words = pages.div_ceil(64);
        Ok(Self {
            base,
            page_count: pages,
            dirty_words: vec![0u64; words],
        })
    }

    /// Marks the page containing `va` as dirty.
    pub fn mark_dirty_va(&mut self, va: u64) -> Result<(), WriteWatchError> {
        if va < self.base {
            return Err(WriteWatchError::OutOfBounds);
        }
        let page_idx = usize::try_from((va - self.base) / WIN_PAGE_SIZE)
            .map_err(|_| WriteWatchError::OutOfBounds)?;
        if page_idx >= self.page_count {
            return Err(WriteWatchError::OutOfBounds);
        }
        let word = page_idx / 64;
        let bit = page_idx % 64;
        self.dirty_words[word] |= 1u64 << bit;
        Ok(())
    }

    /// Collects dirty page base VAs and optionally resets the bitmap (`WRITE_WATCH_FLAG_RESET`).
    pub fn get_write_watch(&mut self, reset: bool) -> Vec<u64> {
        let mut out = Vec::new();
        for (wi, word) in self.dirty_words.iter_mut().enumerate() {
            let mut bits = *word;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let page_idx = wi * 64 + tz;
                if page_idx < self.page_count {
                    out.push(self.base + (page_idx as u64) * WIN_PAGE_SIZE);
                }
                bits &= bits - 1;
            }
            if reset {
                *word = 0;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_split_and_coalesce_roundtrip() {
        let mut t = PlaceholderTable::new();
        t.reserve_placeholder(0x10_0000, 0x4000).unwrap();
        t.split_placeholder(0x10_2000).unwrap();
        assert_eq!(t.regions().len(), 2);
        assert_eq!(t.regions()[0].len, 0x2000);
        assert_eq!(t.regions()[1].base, 0x10_2000);
        t.coalesce_placeholders(0x10_0000, 0x4000).unwrap();
        assert_eq!(t.regions().len(), 1);
        assert_eq!(t.regions()[0].len, 0x4000);
    }

    #[test]
    fn write_watch_tracks_and_resets_dirty_pages() {
        let mut ww = WriteWatchBitmap::new(0x20_0000, 0x4000).unwrap();
        ww.mark_dirty_va(0x20_0100).unwrap();
        ww.mark_dirty_va(0x20_3000).unwrap();
        assert_eq!(
            ww.mark_dirty_va(0x20_4000),
            Err(WriteWatchError::OutOfBounds)
        );
        assert_eq!(ww.get_write_watch(false), vec![0x20_0000, 0x20_3000]);
        assert_eq!(ww.get_write_watch(true), vec![0x20_0000, 0x20_3000]);
        assert!(ww.get_write_watch(false).is_empty());
    }
}
