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

/// Maximum extent count accepted by [`has_any_overlap`] for its scratch buffer
/// (`262_144 * 16 B = 4 MiB`). Larger slices fail closed as overlapping.
pub const MAX_OVERLAP_SORT_EXTENTS: usize = 262_144;

fn has_any_overlap_pairwise(extents: &[Extent]) -> bool {
    let mut i = 0;
    while i < extents.len() {
        let mut j = i + 1;
        while j < extents.len() {
            if ranges_overlap(
                extents[i].start_off,
                u64::from(extents[i].block_count),
                extents[j].start_off,
                u64::from(extents[j].block_count),
            ) || ranges_overlap(
                extents[i].start_block,
                u64::from(extents[i].block_count),
                extents[j].start_block,
                u64::from(extents[j].block_count),
            ) {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

pub(crate) fn has_any_overlap_sorted(extents: &[Extent], ranges: &mut Vec<(u64, u64)>) -> bool {
    for physical in [false, true] {
        ranges.clear();
        for e in extents.iter().filter(|e| e.block_count != 0) {
            let start = if physical { e.start_block } else { e.start_off };
            let Some(end) = start.checked_add(u64::from(e.block_count)) else {
                return true;
            };
            ranges.push((start, end));
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|p| p[0].1 > p[1].0) {
            return true;
        }
    }
    false
}

/// Checks whether a sorted or unsorted slice of extents contains any physical or logical overlap.
///
/// Fails closed (returns `true`) on overflowing ranges (including single-extent
/// slices), when `extents.len()` exceeds [`MAX_OVERLAP_SORT_EXTENTS`], or if the
/// bounded scratch allocation fails. Slices with at most 8 extents use a
/// zero-allocation pairwise check.
#[must_use]
pub fn has_any_overlap(extents: &[Extent]) -> bool {
    for e in extents.iter().filter(|e| e.block_count != 0) {
        let len = u64::from(e.block_count);
        if e.start_off.checked_add(len).is_none() || e.start_block.checked_add(len).is_none() {
            return true;
        }
    }
    if extents.len() < 2 {
        return false;
    }
    if extents.len() > MAX_OVERLAP_SORT_EXTENTS {
        return true;
    }
    if extents.len() <= 8 {
        return has_any_overlap_pairwise(extents);
    }
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    if ranges.try_reserve_exact(extents.len()).is_err() {
        return true;
    }
    has_any_overlap_sorted(extents, &mut ranges)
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
        let end = match start.checked_add(count) {
            Some(end) => end,
            None if !self.runs.is_empty() => return Err(XfsError::ExtentOverlap),
            None => return Err(XfsError::Overflow),
        };
        // Disjoint runs have increasing ends. Only the neighbours at the
        // insertion point can overlap or touch the range being freed.
        let at = self
            .runs
            .partition_point(|&(s, len)| s.saturating_add(len) <= start);
        let left = self.runs[..at].last().copied();
        let right = self.runs[at..].first().copied();
        if left
            .into_iter()
            .chain(right)
            .any(|(s, len)| ranges_overlap(start, count, s, len))
        {
            return Err(XfsError::ExtentOverlap);
        }
        let mut replace = at..at;
        let mut merged = start..end;
        if let Some((s, len)) = left
            && s.checked_add(len) == Some(start)
        {
            replace.start -= 1;
            merged.start = s;
        }
        if let Some((s, len)) = right
            && s == end
        {
            replace.end += 1;
            merged.end = merged.end.checked_add(len).ok_or(XfsError::Overflow)?;
        }
        let merged_len = merged
            .end
            .checked_sub(merged.start)
            .ok_or(XfsError::Overflow)?;
        self.runs.splice(replace, [(merged.start, merged_len)]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_logical_and_physical_ranges_are_unsafe() {
        let base = Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: 1,
            block_count: 1,
        };
        let next = Extent {
            start_off: 1,
            start_block: 2,
            ..base
        };
        assert!(!has_any_overlap(&[base, next]));
        assert!(has_any_overlap(&[
            base,
            Extent {
                start_off: u64::MAX,
                ..next
            }
        ]));
        assert!(has_any_overlap(&[
            base,
            Extent {
                start_block: u64::MAX,
                ..next
            }
        ]));
        // Even alongside zero-length entries, a non-zero overflowing extent fails closed.
        let zero = Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: 0,
            block_count: 0,
        };
        assert!(has_any_overlap(&[
            zero,
            zero,
            Extent {
                start_off: u64::MAX,
                block_count: 2,
                ..zero
            },
        ]));
        assert!(has_any_overlap(&[
            zero,
            zero,
            Extent {
                start_block: u64::MAX,
                block_count: 2,
                ..zero
            },
        ]));
        // Single-extent overflow also fails closed; zero-length or valid singletons pass.
        assert!(has_any_overlap(&[Extent {
            start_off: u64::MAX,
            block_count: 1,
            ..zero
        }]));
        assert!(has_any_overlap(&[Extent {
            start_block: u64::MAX,
            block_count: 1,
            ..zero
        }]));
        assert!(!has_any_overlap(&[Extent {
            start_off: u64::MAX,
            start_block: u64::MAX,
            block_count: 0,
            ..zero
        }]));
        assert!(!has_any_overlap(&[base]));
    }

    #[test]
    fn sort_overlap_path_matches_pairwise_above_threshold() {
        let mut exts = Vec::new();
        for i in 0..12u64 {
            exts.push(Extent {
                state: ExtentState::Normal,
                start_off: (11 - i) * 4,
                start_block: 100 + i * 4,
                block_count: 4,
            });
        }
        assert!(!has_any_overlap(&exts));
        let mut scratch = Vec::with_capacity(exts.len());
        assert!(!has_any_overlap_sorted(&exts, &mut scratch));
        exts.push(Extent {
            state: ExtentState::Normal,
            start_off: 400,
            start_block: 103,
            block_count: 1,
        });
        assert!(has_any_overlap(&exts));
        assert!(has_any_overlap_sorted(&exts, &mut scratch));
        assert!(has_any_overlap_pairwise(&exts));
    }

    #[test]
    fn free_merges_both_neighbours_without_changing_other_runs() {
        let mut tree = FreeExtentTree::new(30, 3);
        for (start, len) in [(50, 5), (10, 4), (20, 2), (25, 2)] {
            tree.free(start, len).unwrap();
        }
        assert_eq!(tree.runs(), &[(10, 4), (20, 2), (25, 2), (30, 3), (50, 5)]);
        let original = tree.clone();
        for (start, len) in [(19, 2), (21, 2), (20, 2), (22, 4), (9, 47)] {
            assert_eq!(tree.free(start, len), Err(XfsError::ExtentOverlap));
            assert_eq!(tree, original);
        }
        tree.free(22, 3).unwrap();
        tree.free(27, 1).unwrap();
        tree.free(29, 1).unwrap();
        tree.free(51, 0).unwrap();
        assert_eq!(tree.runs(), &[(10, 4), (20, 8), (29, 4), (50, 5)]);
        assert_eq!(tree.free_blocks(), 21);
    }

    #[test]
    fn free_at_the_last_representable_endpoint() {
        let mut tree = FreeExtentTree::new(0, 0);
        assert_eq!(tree.free(u64::MAX, 1), Err(XfsError::Overflow));
        tree.free(u64::MAX - 2, 2).unwrap();
        tree.free(u64::MAX - 3, 1).unwrap();
        assert_eq!(tree.free(u64::MAX, 1), Err(XfsError::ExtentOverlap));
        assert_eq!(tree.runs(), &[(u64::MAX - 3, 3)]);
    }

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
