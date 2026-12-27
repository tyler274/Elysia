//! Pure-safe physical interval subtraction for early-boot `PAGE_OFFSET` gap
//! mapping (`DAB-1829`).
//!
//! UEFI firmware such as OVMF Q35 can mark regions like `0x800000..0x900000`
//! (`EFI_ACPI_MEMORY_NVS` / `EFI_RESERVED_MEMORY_TYPE`) as non-RAM inside the
//! loaded kernel image footprint (`.data+.bss` / `__init_pages`). Mapping only
//! `HVM_MEMMAP_TYPE_RAM` regions at `PAGE_OFFSET` leaves those holes unmapped,
//! causing a `#PF` when the kernel translates its own PML4 or metadata pages
//! through `PageOffsetTranslator`.
//!
//! This module computes the exact, non-overlapping, page-aligned uncovered
//! sub-ranges of target physical intervals relative to already-mapped RAM
//! intervals without heap allocation.

#![forbid(unsafe_code)]

use crate::PAGE_SIZE;

/// Maximum number of uncovered gap intervals tracked on the early-boot stack.
pub const MAX_GAP_RANGES: usize = 64;

/// Half-open physical byte interval `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysRange {
    /// Inclusive physical start address.
    pub start: usize,
    /// Exclusive physical end address.
    pub end: usize,
}

impl PhysRange {
    /// Empty sentinel range.
    pub const EMPTY: Self = Self { start: 0, end: 0 };

    /// Constructs a half-open range `[start, end)`.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Returns `true` iff `start < end`.
    #[must_use]
    pub const fn is_non_empty(self) -> bool {
        self.start < self.end
    }

    /// Returns `true` iff `start >= end`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    /// Returns the byte length (0 if `end <= start`).
    #[must_use]
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` iff both `start` and `end` are aligned to `PAGE_SIZE`.
    #[must_use]
    pub const fn is_page_aligned(self) -> bool {
        (self.start & (PAGE_SIZE - 1)) == 0 && (self.end & (PAGE_SIZE - 1)) == 0
    }

    /// Returns `true` iff both ranges are non-empty and overlap.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.is_non_empty()
            && other.is_non_empty()
            && self.start < other.end
            && other.start < self.end
    }
}

/// Errors returned when computing uncovered physical intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapMapError {
    /// Output or scratch buffer cannot hold all uncovered fragments.
    CapacityExceeded,
}

/// Aligns `[pa, pa + len)` outward to `PAGE_SIZE` boundaries and clamps the
/// start to at least `floor` (which must be page-aligned for page-aligned output).
///
/// Returns `None` if `len == 0`, `pa + len` overflows, or the entire range lies
/// at or below `floor`.
#[must_use]
pub const fn align_page_range_above(pa: usize, len: usize, floor: usize) -> Option<PhysRange> {
    if len == 0 {
        return None;
    }
    let Some(raw_end) = pa.checked_add(len) else {
        return None;
    };
    if raw_end <= floor {
        return None;
    }
    let page_mask = PAGE_SIZE - 1;
    let aligned_start = pa & !page_mask;
    let start = if aligned_start < floor {
        floor
    } else {
        aligned_start
    };
    let Some(rounded_end) = raw_end.checked_add(page_mask) else {
        return None;
    };
    let end = rounded_end & !page_mask;
    if end <= start {
        return None;
    }
    Some(PhysRange { start, end })
}

fn sort_ranges_by_start(ranges: &mut [PhysRange]) {
    let mut i = 1;
    while i < ranges.len() {
        let key = ranges[i];
        let mut j = i;
        while j > 0 && ranges[j - 1].start > key.start {
            ranges[j] = ranges[j - 1];
            j -= 1;
        }
        ranges[j] = key;
        i += 1;
    }
}

/// Subtracts every interval in `covered` from `target`, writing the disjoint,
/// sorted, non-empty uncovered sub-ranges into `out`.
pub fn subtract_phys_range_list(
    target: PhysRange,
    covered: &[PhysRange],
    out: &mut [PhysRange],
) -> Result<usize, GapMapError> {
    if !target.is_non_empty() {
        return Ok(0);
    }
    if out.is_empty() {
        return Err(GapMapError::CapacityExceeded);
    }

    out[0] = target;
    let mut count = 1usize;

    for &cov in covered {
        if !cov.is_non_empty() {
            continue;
        }
        let mut i = 0usize;
        while i < count {
            let cur = out[i];
            if cov.end <= cur.start || cov.start >= cur.end {
                i += 1;
                continue;
            }
            let has_left = cov.start > cur.start;
            let has_right = cov.end < cur.end;
            match (has_left, has_right) {
                (true, true) => {
                    if count >= out.len() {
                        return Err(GapMapError::CapacityExceeded);
                    }
                    out[i] = PhysRange::new(cur.start, cov.start);
                    out[count] = PhysRange::new(cov.end, cur.end);
                    count += 1;
                    i += 1;
                }
                (true, false) => {
                    out[i] = PhysRange::new(cur.start, cov.start);
                    i += 1;
                }
                (false, true) => {
                    out[i] = PhysRange::new(cov.end, cur.end);
                    i += 1;
                }
                (false, false) => {
                    count -= 1;
                    out[i] = out[count];
                }
            }
        }
    }

    sort_ranges_by_start(&mut out[..count]);
    Ok(count)
}

/// Computes all deduplicated, disjoint, sorted, non-empty sub-ranges of
/// `targets` that are not covered by `covered`, writing them into `out`.
pub fn collect_uncovered_page_ranges(
    targets: &[PhysRange],
    covered: &[PhysRange],
    out: &mut [PhysRange],
) -> Result<usize, GapMapError> {
    let mut tmp = [PhysRange::EMPTY; MAX_GAP_RANGES];
    let mut tmp2 = [PhysRange::EMPTY; MAX_GAP_RANGES];
    let mut emitted_len = 0usize;

    for &target in targets {
        if !target.is_non_empty() {
            continue;
        }
        let n = subtract_phys_range_list(target, covered, &mut tmp)?;
        for &gap in &tmp[..n] {
            let m = subtract_phys_range_list(gap, &out[..emitted_len], &mut tmp2)?;
            if emitted_len.checked_add(m).is_none_or(|sum| sum > out.len()) {
                return Err(GapMapError::CapacityExceeded);
            }
            for (dst, &src) in out[emitted_len..emitted_len + m].iter_mut().zip(&tmp2[..m]) {
                *dst = src;
            }
            emitted_len += m;
        }
    }

    sort_ranges_by_start(&mut out[..emitted_len]);
    Ok(emitted_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ovmf_fragmented_hole_inside_kernel_image() {
        // OVMF Q35 reserves 0x800000..0x900000 inside image 0x100000..0x95c000.
        let image = PhysRange::new(0x0010_0000, 0x0095_c000);
        let ram = [
            PhysRange::new(0x0010_0000, 0x0080_0000),
            PhysRange::new(0x0090_0000, 0x8000_0000),
        ];
        let mut out = [PhysRange::EMPTY; MAX_GAP_RANGES];
        let n = collect_uncovered_page_ranges(&[image], &ram, &mut out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(out[0], PhysRange::new(0x0080_0000, 0x0090_0000));
        assert!(out[0].is_page_aligned());
    }

    #[test]
    fn firecracker_contiguous_ram_emits_zero_gaps() {
        let image = PhysRange::new(0x0010_0000, 0x0095_c000);
        let pvh_meta = PhysRange::new(0x0010_0000, 0x0010_1000);
        let ram = [PhysRange::new(0x0010_0000, 0x2000_0000)];
        let mut out = [PhysRange::EMPTY; MAX_GAP_RANGES];
        let n = collect_uncovered_page_ranges(&[image, pvh_meta], &ram, &mut out).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn partial_edge_overlaps_and_unsorted_covered_ranges() {
        let target = PhysRange::new(0x0010_0000, 0x0095_c000);
        let ram = [
            PhysRange::new(0x0085_0000, 0x00a0_0000),
            PhysRange::new(0x0040_0000, 0x0050_0000),
            PhysRange::new(0x0008_0000, 0x0020_0000),
            PhysRange::new(0x0048_0000, 0x0058_0000),
        ];
        let mut out = [PhysRange::EMPTY; MAX_GAP_RANGES];
        let n = collect_uncovered_page_ranges(&[target], &ram, &mut out).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0], PhysRange::new(0x0020_0000, 0x0040_0000));
        assert_eq!(out[1], PhysRange::new(0x0058_0000, 0x0085_0000));
        for a in 0..n {
            for r in &ram {
                assert!(!out[a].overlaps(*r));
            }
            if a + 1 < n {
                assert!(out[a].end <= out[a + 1].start);
            }
        }
    }

    #[test]
    fn deduplicates_overlapping_metadata_targets_inside_hole() {
        let image = PhysRange::new(0x0010_0000, 0x0095_c000);
        let meta_in_hole = PhysRange::new(0x0085_c000, 0x0085_d000);
        let meta_straddling = PhysRange::new(0x008f_f000, 0x0090_2000);
        let extra_hole = PhysRange::new(0x00c0_0000, 0x00c0_2000);
        let ram = [
            PhysRange::new(0x0010_0000, 0x0080_0000),
            PhysRange::new(0x0090_0000, 0x00b0_0000),
        ];
        let mut out = [PhysRange::EMPTY; MAX_GAP_RANGES];
        let n = collect_uncovered_page_ranges(
            &[image, meta_in_hole, meta_straddling, extra_hole],
            &ram,
            &mut out,
        )
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0], PhysRange::new(0x0080_0000, 0x0090_0000));
        assert_eq!(out[1], PhysRange::new(0x00c0_0000, 0x00c0_2000));
    }

    #[test]
    fn align_page_range_above_clamps_and_handles_overflow() {
        assert_eq!(
            align_page_range_above(0x000f_f800, 0x1000, 0x0010_0000),
            Some(PhysRange::new(0x0010_0000, 0x0010_1000))
        );
        assert_eq!(
            align_page_range_above(0x0008_0000, 0x2000, 0x0010_0000),
            None
        );
        assert_eq!(align_page_range_above(0x0010_0000, 0, 0x0010_0000), None);
        assert_eq!(
            align_page_range_above(usize::MAX - 0x100, 0x200, 0x0010_0000),
            None
        );
        assert_eq!(
            align_page_range_above(0x0085_c123, 0x100, 0x0010_0000),
            Some(PhysRange::new(0x0085_c000, 0x0085_d000))
        );
    }

    #[test]
    fn capacity_exceeded_fails_closed() {
        let target = PhysRange::new(0x0010_0000, 0x0050_0000);
        let ram = [PhysRange::new(0x0020_0000, 0x0030_0000)];
        let mut tiny = [PhysRange::EMPTY; 1];
        assert_eq!(
            subtract_phys_range_list(target, &ram, &mut tiny),
            Err(GapMapError::CapacityExceeded)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_subtract_two_covered_disjoint_and_bounded() {
        let t_start: usize = (kani::any::<u8>() as usize) * PAGE_SIZE;
        let t_end: usize = (kani::any::<u8>() as usize) * PAGE_SIZE;
        let c1_start: usize = (kani::any::<u8>() as usize) * PAGE_SIZE;
        let c1_end: usize = (kani::any::<u8>() as usize) * PAGE_SIZE;
        let c2_start: usize = (kani::any::<u8>() as usize) * PAGE_SIZE;
        let c2_end: usize = (kani::any::<u8>() as usize) * PAGE_SIZE;
        let target = PhysRange::new(t_start, t_end);
        let covered = [
            PhysRange::new(c1_start, c1_end),
            PhysRange::new(c2_start, c2_end),
        ];
        let mut out = [PhysRange::EMPTY; 4];
        if let Ok(n) = subtract_phys_range_list(target, &covered, &mut out) {
            assert!(n <= out.len());
            let mut i = 0;
            while i < n {
                let g = out[i];
                assert!(g.is_non_empty());
                assert!(g.is_page_aligned());
                assert!(g.start >= target.start && g.end <= target.end);
                assert!(!g.overlaps(covered[0]));
                assert!(!g.overlaps(covered[1]));
                if i + 1 < n {
                    assert!(g.end <= out[i + 1].start);
                }
                i += 1;
            }
        }
    }

    #[kani::proof]
    fn kani_align_page_range_above_aligned_and_clamped() {
        let pa: usize = kani::any();
        let len: usize = kani::any();
        let floor_pages: usize = kani::any::<usize>() & 0x00ff_ffff;
        let floor = floor_pages * PAGE_SIZE;
        if let Some(r) = align_page_range_above(pa, len, floor) {
            assert!(r.is_non_empty());
            assert!(r.is_page_aligned());
            assert!(r.start >= floor);
        }
    }
}
