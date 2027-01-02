//! Pure-safe writeback policy helpers for `MAP_SHARED` file-backed mappings.

use elysia_core::error::{KernelError, Result};

/// Returns `true` when `mprotect` must flush a `MAP_SHARED` file VMA before
/// updating permissions (write permission is being removed from a writable
/// file-backed shared mapping).
#[must_use]
pub const fn shared_file_flush_needed_for_mprotect(
    was_writable: bool,
    now_writable: bool,
    is_shared_file: bool,
) -> bool {
    is_shared_file && was_writable && !now_writable
}

/// Returns `true` when `mmap` may replace existing VMAs (`MAP_FIXED` with
/// non-zero length) and must flush overlapping writable `MAP_SHARED` file VMAs
/// beforehand.
#[must_use]
pub const fn shared_file_flush_needed_for_mmap(is_map_fixed: bool, len: usize) -> bool {
    is_map_fixed && len > 0
}

/// Returns `true` when task exit tears down the thread group's address space
/// and must flush writable `MAP_SHARED` file VMAs first.
#[must_use]
pub const fn shared_file_flush_needed_for_exit(escalate_to_group_exit: bool) -> bool {
    escalate_to_group_exit
}

/// Validates progress of a single `write_at` step during `MAP_SHARED` writeback.
///
/// A zero-byte return before all dirty bytes are written indicates a short
/// writeback (e.g. out of space) and must fail explicitly instead of silently
/// reporting `Ok(())`.
///
/// # Errors
/// Returns [`KernelError::NoSpace`] when `written == 0`.
pub const fn shared_file_writeback_step(written: usize) -> Result<usize> {
    if written == 0 {
        Err(KernelError::NoSpace)
    } else {
        Ok(written)
    }
}

/// Computes the `(file_offset, byte_len)` overlap for a `MAP_SHARED` file VMA.
///
/// Passing `req == None` selects the entire VMA (used on process exit).
/// Returns `None` when the requested range does not overlap the VMA.
#[must_use]
pub const fn shared_file_overlap_range(
    req: Option<(usize, usize)>,
    vma_start: usize,
    vma_end: usize,
    mapping_offset: usize,
) -> Option<(usize, usize)> {
    if vma_start >= vma_end {
        return None;
    }
    let (ov_start, ov_end) = match req {
        Some((req_start, req_end)) => {
            let s = if req_start > vma_start {
                req_start
            } else {
                vma_start
            };
            let e = if req_end < vma_end { req_end } else { vma_end };
            (s, e)
        }
        None => (vma_start, vma_end),
    };
    if ov_start >= ov_end {
        return None;
    }
    let file_start = mapping_offset.saturating_add(ov_start - vma_start);
    Some((file_start, ov_end - ov_start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writeback_step_rejects_zero_progress() {
        assert_eq!(shared_file_writeback_step(0), Err(KernelError::NoSpace));
        assert_eq!(shared_file_writeback_step(1), Ok(1));
        assert_eq!(shared_file_writeback_step(4096), Ok(4096));
    }

    #[test]
    fn mprotect_flushes_only_shared_file_write_downgrade() {
        assert!(shared_file_flush_needed_for_mprotect(true, false, true));
        assert!(!shared_file_flush_needed_for_mprotect(true, true, true));
        assert!(!shared_file_flush_needed_for_mprotect(false, false, true));
        assert!(!shared_file_flush_needed_for_mprotect(false, true, true));
        assert!(!shared_file_flush_needed_for_mprotect(true, false, false));
    }

    #[test]
    fn mmap_and_exit_flush_predicates() {
        assert!(shared_file_flush_needed_for_mmap(true, 4096));
        assert!(!shared_file_flush_needed_for_mmap(false, 4096));
        assert!(!shared_file_flush_needed_for_mmap(true, 0));

        assert!(shared_file_flush_needed_for_exit(true));
        assert!(!shared_file_flush_needed_for_exit(false));
    }

    #[test]
    fn overlap_range_handles_full_partial_and_disjoint() {
        assert_eq!(
            shared_file_overlap_range(None, 0x1000, 0x4000, 0x2000),
            Some((0x2000, 0x3000))
        );
        assert_eq!(
            shared_file_overlap_range(Some((0x2000, 0x3000)), 0x1000, 0x4000, 0x2000),
            Some((0x3000, 0x1000))
        );
        assert_eq!(
            shared_file_overlap_range(Some((0x4000, 0x5000)), 0x1000, 0x4000, 0x2000),
            None
        );
        assert_eq!(
            shared_file_overlap_range(Some((0x1000, 0x2000)), 0x3000, 0x3000, 0),
            None
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_shared_writeback_predicates() {
        let was_w: bool = kani::any();
        let now_w: bool = kani::any();
        let is_sf: bool = kani::any();
        assert_eq!(
            shared_file_flush_needed_for_mprotect(was_w, now_w, is_sf),
            is_sf && was_w && !now_w
        );
        let written: usize = kani::any();
        assert_eq!(shared_file_writeback_step(written).is_ok(), written > 0);
        let is_fixed: bool = kani::any();
        let len: usize = kani::any();
        assert_eq!(
            shared_file_flush_needed_for_mmap(is_fixed, len),
            is_fixed && len > 0
        );
    }
}
