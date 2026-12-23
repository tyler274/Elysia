//! ELF sparse coredump hole-skipping encoder and layout verifier.

/// Page size used for zero-page hole elision (4 KiB).
pub const CORE_PAGE_SIZE: u64 = 4096;

/// Errors returned when validating sparse coredump segment descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    /// Segment file size exceeded virtual memory size.
    FileExceedsVirt,
    /// Segment file offset overlapped the preceding segment or went backwards.
    NonMonotonicOffset,
    /// Address or offset arithmetic overflowed `u64`.
    Overflow,
    /// Output slice could not hold planned segments.
    OutputTooSmall,
}

/// ELF `PT_LOAD` coredump segment descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreSegment {
    /// File offset of serialized non-zero pages.
    pub file_offset: u64,
    /// Virtual start address in the dumped process.
    pub vaddr: u64,
    /// Serialized byte length written to the coredump file.
    pub file_size: u64,
    /// Full virtual memory span in the dumped process.
    pub virt_size: u64,
}

/// Verifies a sequence of sparse coredump segments has overflow-free spans,
/// `file_size <= virt_size`, and monotonically non-overlapping file offsets.
pub fn verify_sparse_layout(segs: &[CoreSegment]) -> Result<u64, CoreError> {
    let mut prev_file_end = 0u64;
    for s in segs {
        if s.file_size > s.virt_size {
            return Err(CoreError::FileExceedsVirt);
        }
        let _ = s
            .vaddr
            .checked_add(s.virt_size)
            .ok_or(CoreError::Overflow)?;
        if s.file_offset < prev_file_end {
            return Err(CoreError::NonMonotonicOffset);
        }
        prev_file_end = s
            .file_offset
            .checked_add(s.file_size)
            .ok_or(CoreError::Overflow)?;
    }
    Ok(prev_file_end)
}

/// Plans a sparse coredump segment layout over `pages` (each tagged `is_zero`),
/// eliding all-zero pages while preserving exact virtual addresses.
///
/// Returns `(segments_written, total_file_bytes)`.
pub fn plan_sparse_segments(
    base_vaddr: u64,
    initial_file_off: u64,
    is_zero: &[bool],
    out: &mut [CoreSegment],
) -> Result<(usize, u64), CoreError> {
    let mut count = 0usize;
    let mut file_off = initial_file_off;
    let mut i = 0usize;
    while i < is_zero.len() {
        let vaddr_off = (i as u64)
            .checked_mul(CORE_PAGE_SIZE)
            .ok_or(CoreError::Overflow)?;
        let seg_vaddr = base_vaddr
            .checked_add(vaddr_off)
            .ok_or(CoreError::Overflow)?;
        let start = i;
        let zero_run = is_zero[i];
        while i < is_zero.len() && is_zero[i] == zero_run {
            i += 1;
        }
        let pages = (i - start) as u64;
        let virt_size = pages
            .checked_mul(CORE_PAGE_SIZE)
            .ok_or(CoreError::Overflow)?;
        let file_size = if zero_run { 0 } else { virt_size };
        if count >= out.len() {
            return Err(CoreError::OutputTooSmall);
        }
        out[count] = CoreSegment {
            file_offset: file_off,
            vaddr: seg_vaddr,
            file_size,
            virt_size,
        };
        file_off = file_off.checked_add(file_size).ok_or(CoreError::Overflow)?;
        count += 1;
    }
    Ok((count, file_off))
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn sparse_planner_elides_zero_pages_and_verifies() {
        let pages = [false, true, true, false, false];
        let mut out = [CoreSegment {
            file_offset: 0,
            vaddr: 0,
            file_size: 0,
            virt_size: 0,
        }; 4];
        let (n, end) = plan_sparse_segments(0x10_0000, 0x1000, &pages, &mut out).unwrap();
        assert_eq!(n, 3);
        assert_eq!(out[1].file_size, 0);
        assert_eq!(out[1].virt_size, 2 * CORE_PAGE_SIZE);
        assert_eq!(end, 0x1000 + 3 * CORE_PAGE_SIZE);
        assert_eq!(verify_sparse_layout(&out[..n]), Ok(end));
    }

    #[test]
    fn layout_verifier_rejects_bad_sizes_and_overlap() {
        assert_eq!(
            verify_sparse_layout(&[CoreSegment {
                file_offset: 0,
                vaddr: 0,
                file_size: 8192,
                virt_size: 4096,
            }]),
            Err(CoreError::FileExceedsVirt)
        );
        assert_eq!(
            verify_sparse_layout(&[
                CoreSegment {
                    file_offset: 0,
                    vaddr: 0,
                    file_size: 4096,
                    virt_size: 4096,
                },
                CoreSegment {
                    file_offset: 2048,
                    vaddr: 4096,
                    file_size: 4096,
                    virt_size: 4096,
                },
            ]),
            Err(CoreError::NonMonotonicOffset)
        );
    }
}
