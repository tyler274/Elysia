//! 128-bit XFS `xfs_bmbt_rec` extent codec, overlap checks, and free-extent allocator.

use crate::XfsError;
use alloc::vec::Vec;

/// Extent record state (`br_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentState {
    /// Normal written extent (`XFS_EXT_NORM`).
    Normal,
    /// Preallocated unwritten extent (`XFS_EXT_UNWRITTEN`).
    Unwritten,
}

/// Decoded XFS `bmbt` extent mapping logical offset to physical filesystem block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Normal vs unwritten flag.
    pub state: ExtentState,
    /// Logical starting file offset in blocks (54 bits).
    pub start_off: u64,
    /// Physical starting filesystem block (52 bits).
    pub start_block: u64,
    /// Extent length in blocks (21 bits, must be `> 0`).
    pub block_count: u32,
}

impl Extent {
    /// Encodes this extent into the canonical 128-bit big-endian XFS `xfs_bmbt_rec` layout.
    ///
    /// Layout:
    /// - bit 127: `state` (`0` = norm, `1` = unwritten)
    /// - bits 126..=73 (54 bits): `start_off`
    /// - bits 72..=21 (52 bits): `start_block`
    /// - bits 20..=0 (21 bits): `block_count`
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if any field overflows its bit width or `block_count == 0`.
    pub const fn encode(self) -> Result<[u8; 16], XfsError> {
        if self.block_count == 0 || self.block_count > ((1u32 << 21) - 1) {
            return Err(XfsError::InvalidGeometry);
        }
        if self.start_off > ((1u64 << 54) - 1) || self.start_block > ((1u64 << 52) - 1) {
            return Err(XfsError::InvalidGeometry);
        }
        let state_bit: u128 = match self.state {
            ExtentState::Normal => 0,
            ExtentState::Unwritten => 1u128 << 127,
        };
        let raw = state_bit
            | ((self.start_off as u128) << 73)
            | ((self.start_block as u128) << 21)
            | (self.block_count as u128);
        Ok(raw.to_be_bytes())
    }

    /// Decodes a 128-bit big-endian XFS `xfs_bmbt_rec` record.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if `block_count == 0`.
    pub const fn decode(raw: [u8; 16]) -> Result<Self, XfsError> {
        let v = u128::from_be_bytes(raw);
        let state = if (v >> 127) != 0 {
            ExtentState::Unwritten
        } else {
            ExtentState::Normal
        };
        let start_off = ((v >> 73) & ((1u128 << 54) - 1)) as u64;
        let start_block = ((v >> 21) & ((1u128 << 52) - 1)) as u64;
        let block_count = (v & ((1u128 << 21) - 1)) as u32;
        if block_count == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(Self {
            state,
            start_off,
            start_block,
            block_count,
        })
    }
}

/// Pure range-overlap predicate for half-open block intervals `[start_a, start_a + len_a)`
/// and `[start_b, start_b + len_b)`. Returns `true` if they overlap or overflow.
#[must_use]
pub const fn ranges_overlap(start_a: u64, len_a: u64, start_b: u64, len_b: u64) -> bool {
    if len_a == 0 || len_b == 0 {
        return false;
    }
    let Some(end_a) = start_a.checked_add(len_a) else {
        return true;
    };
    let Some(end_b) = start_b.checked_add(len_b) else {
        return true;
    };
    start_a < end_b && start_b < end_a
}

/// Checks whether a sorted or unsorted slice of extents contains any physical or logical overlap.
#[must_use]
pub fn has_any_overlap(extents: &[Extent]) -> bool {
    let mut i = 0;
    while i < extents.len() {
        let mut j = i + 1;
        while j < extents.len() {
            if ranges_overlap(
                extents[i].start_off,
                extents[i].block_count as u64,
                extents[j].start_off,
                extents[j].block_count as u64,
            ) || ranges_overlap(
                extents[i].start_block,
                extents[i].block_count as u64,
                extents[j].start_block,
                extents[j].block_count as u64,
            ) {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

/// Simple sorted free-extent allocator maintaining non-overlapping free runs and
/// exact block conservation inside an allocation group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeExtentTree {
    /// Sorted list of `(start_block, count)` free runs.
    runs: Vec<(u64, u64)>,
}

impl FreeExtentTree {
    /// Initializes a free-extent tree with a single contiguous free range.
    ///
    /// Wrapping ranges where `start_block + count` overflows `u64` are ignored
    /// so the tree never stores an invalid interval.
    #[must_use]
    pub fn new(start_block: u64, count: u64) -> Self {
        let mut runs = Vec::new();
        if count > 0 && start_block.checked_add(count).is_some() {
            runs.push((start_block, count));
        }
        Self { runs }
    }

    /// Initializes a free-extent tree, failing closed on wrapping ranges.
    ///
    /// # Errors
    /// Returns [`XfsError::Overflow`] if `count > 0` and `start_block + count` overflows `u64`.
    pub fn try_new(start_block: u64, count: u64) -> Result<Self, XfsError> {
        let mut runs = Vec::new();
        if count > 0 {
            let _ = start_block.checked_add(count).ok_or(XfsError::Overflow)?;
            runs.push((start_block, count));
        }
        Ok(Self { runs })
    }

    /// Returns total free blocks currently tracked.
    #[must_use]
    pub fn free_blocks(&self) -> u64 {
        self.runs.iter().map(|(_, c)| *c).sum()
    }

    /// Returns the sorted slice of disjoint `(start_block, count)` free runs.
    #[must_use]
    pub fn runs(&self) -> &[(u64, u64)] {
        &self.runs
    }

    /// Allocates `count` contiguous blocks (first-fit), returning the starting block.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if `count == 0` or [`XfsError::NoSpace`] if exhausted.
    pub fn alloc(&mut self, count: u64) -> Result<u64, XfsError> {
        if count == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        for i in 0..self.runs.len() {
            let (start, len) = self.runs[i];
            if len >= count {
                if len == count {
                    self.runs.remove(i);
                } else {
                    self.runs[i] = (start + count, len - count);
                }
                return Ok(start);
            }
        }
        Err(XfsError::NoSpace)
    }

    /// Frees `[start, start + count)`, rejecting overlaps and coalescing adjacent runs.
    ///
    /// # Errors
    /// Returns [`XfsError::ExtentOverlap`] if the range overlaps an already-free run.
    pub fn free(&mut self, start: u64, count: u64) -> Result<(), XfsError> {
        if count == 0 {
            return Ok(());
        }
        for &(rs, rl) in &self.runs {
            if ranges_overlap(start, count, rs, rl) {
                return Err(XfsError::ExtentOverlap);
            }
        }
        let end = start.checked_add(count).ok_or(XfsError::Overflow)?;
        let mut new_start = start;
        let mut new_end = end;
        let mut merged = Vec::with_capacity(self.runs.len() + 1);
        let mut inserted = false;

        for &(rs, rl) in &self.runs {
            let re = rs + rl;
            if re < new_start {
                merged.push((rs, rl));
            } else if rs > new_end {
                if !inserted {
                    merged.push((new_start, new_end - new_start));
                    inserted = true;
                }
                merged.push((rs, rl));
            } else {
                if rs < new_start {
                    new_start = rs;
                }
                if re > new_end {
                    new_end = re;
                }
            }
        }
        if !inserted {
            merged.push((new_start, new_end - new_start));
        }
        self.runs = merged;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bmbt_rec_roundtrip_and_allocator_coalesce() {
        let e = Extent {
            state: ExtentState::Unwritten,
            start_off: 42,
            start_block: 1024,
            block_count: 17,
        };
        let raw = e.encode().unwrap();
        assert_eq!(Extent::decode(raw).unwrap(), e);

        let mut tree = FreeExtentTree::new(4, 100);
        let a = tree.alloc(10).unwrap();
        let b = tree.alloc(20).unwrap();
        assert_eq!((a, b, tree.free_blocks()), (4, 14, 70));
        assert!(tree.free(34, 5).is_err()); // overlaps remaining free run [34, 104)
        tree.free(a, 10).unwrap();
        tree.free(b, 20).unwrap();
        assert_eq!(tree.free_blocks(), 100);
        assert_eq!(tree.runs, alloc::vec![(4, 100)]);

        // Wrapping ranges fail closed.
        assert_eq!(FreeExtentTree::new(u64::MAX - 2, 10).free_blocks(), 0);
        assert_eq!(
            FreeExtentTree::try_new(u64::MAX - 2, 10),
            Err(XfsError::Overflow)
        );
        assert_eq!(
            FreeExtentTree::try_new(u64::MAX - 2, 2)
                .unwrap()
                .free_blocks(),
            2
        );
    }
}
