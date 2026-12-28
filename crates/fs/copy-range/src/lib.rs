//! Pure-safe Linux `copy_file_range(2)` argument validation, chunk sizing,
//! saturating offset advancement, and partial-progress error handling.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Error returned by `copy_file_range(2)` / `splice(2)` validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyRangeError {
    /// Non-zero/unknown flags, negative offset, invalid pipe combination, or
    /// identical source/destination (`EINVAL`).
    InvalidValue,
    /// Offset pointer supplied for a pipe file descriptor (`ESPIPE`).
    SeekPipe,
}

/// `SPLICE_F_MOVE`: hint to move pages instead of copying.
pub const SPLICE_F_MOVE: u32 = 0x01;
/// `SPLICE_F_NONBLOCK`: do not block on I/O.
pub const SPLICE_F_NONBLOCK: u32 = 0x02;
/// `SPLICE_F_MORE`: hint that more data will follow in a subsequent splice.
pub const SPLICE_F_MORE: u32 = 0x04;
/// `SPLICE_F_GIFT`: pages passed in are a gift to the kernel.
pub const SPLICE_F_GIFT: u32 = 0x08;
/// Bitmask of all defined Linux `splice(2)` flags.
pub const SPLICE_F_VALID_MASK: u32 =
    SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;

/// Validates `splice(2)` flags (rejects unknown bits with `InvalidValue`).
pub const fn validate_splice_flags(flags: u32) -> Result<(), CopyRangeError> {
    if (flags & !SPLICE_F_VALID_MASK) != 0 {
        return Err(CopyRangeError::InvalidValue);
    }
    Ok(())
}

/// Validates `splice(2)` endpoint types and offset-pointer presence.
///
/// Linux requires at least one endpoint to be a pipe (`EINVAL` otherwise) and
/// forbids supplying an explicit offset pointer for a pipe endpoint (`ESPIPE`).
pub const fn validate_splice_endpoints(
    in_is_pipe: bool,
    out_is_pipe: bool,
    has_off_in: bool,
    has_off_out: bool,
) -> Result<(), CopyRangeError> {
    if !in_is_pipe && !out_is_pipe {
        return Err(CopyRangeError::InvalidValue);
    }
    if (in_is_pipe && has_off_in) || (out_is_pipe && has_off_out) {
        return Err(CopyRangeError::SeekPipe);
    }
    Ok(())
}

/// Error returned by `fallocate(2)` argument validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallocError {
    /// Invalid offset, length, or mutually exclusive mode bits (`EINVAL`).
    InvalidValue,
    /// Offset + length overflows `i64::MAX` (`EFBIG`).
    FileTooBig,
    /// Requested `fallocate(2)` mode bit is unsupported (`EOPNOTSUPP`).
    NotSupported,
}

/// `FALLOC_FL_KEEP_SIZE`: do not extend logical file size.
pub const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
/// `FALLOC_FL_PUNCH_HOLE`: zero and deallocate `[offset, offset + len)` with `KEEP_SIZE`.
pub const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;
/// `FALLOC_FL_COLLAPSE_RANGE`: unsupported range collapse flag.
pub const FALLOC_FL_COLLAPSE_RANGE: i32 = 0x08;
/// `FALLOC_FL_ZERO_RANGE`: zero `[offset, offset + len)`.
pub const FALLOC_FL_ZERO_RANGE: i32 = 0x10;
/// `FALLOC_FL_INSERT_RANGE`: unsupported range insert flag.
pub const FALLOC_FL_INSERT_RANGE: i32 = 0x20;
/// `FALLOC_FL_UNSHARE_RANGE`: unsupported range unshare flag.
pub const FALLOC_FL_UNSHARE_RANGE: i32 = 0x40;
/// Bitmask of `fallocate(2)` mode flags supported by this validator.
pub const FALLOC_FL_SUPPORTED_MASK: i32 =
    FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;

/// Validated `fallocate(2)` operation descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallocOp {
    /// Ensure `[offset, offset + len)` is allocated, optionally keeping file size.
    Allocate {
        /// Byte offset (`>= 0`).
        offset: u64,
        /// Byte length (`> 0`).
        len: u64,
        /// End offset (`offset + len <= i64::MAX as u64`).
        end: u64,
        /// Whether `FALLOC_FL_KEEP_SIZE` was requested.
        keep_size: bool,
    },
    /// Zero `[offset, offset + len)` without altering logical file size.
    PunchHole {
        /// Byte offset (`>= 0`).
        offset: u64,
        /// Byte length (`> 0`).
        len: u64,
    },
    /// Zero `[offset, offset + len)`, optionally extending file size.
    ZeroRange {
        /// Byte offset (`>= 0`).
        offset: u64,
        /// Byte length (`> 0`).
        len: u64,
        /// End offset (`offset + len <= i64::MAX as u64`).
        end: u64,
        /// Whether `FALLOC_FL_KEEP_SIZE` was requested.
        keep_size: bool,
    },
}

impl FallocOp {
    /// Returns the new logical size when this operation should extend `cur_size`.
    #[must_use]
    pub const fn extend_to(self, cur_size: u64) -> Option<u64> {
        match self {
            Self::Allocate {
                end,
                keep_size: false,
                ..
            }
            | Self::ZeroRange {
                end,
                keep_size: false,
                ..
            } if end > cur_size => Some(end),
            _ => None,
        }
    }

    /// Returns the existing-file byte range `[start, end)` that must be zeroed.
    #[must_use]
    pub const fn zero_range(self, cur_size: u64) -> Option<(u64, u64)> {
        let (off, end) = match self {
            Self::Allocate { .. } => return None,
            Self::PunchHole { offset, len } => (offset, offset.saturating_add(len)),
            Self::ZeroRange { offset, end, .. } => (offset, end),
        };
        let zend = if end < cur_size { end } else { cur_size };
        if off < zend { Some((off, zend)) } else { None }
    }
}

/// Validates Linux `fallocate(2)` arguments (`mode`, `offset`, `len`).
pub const fn validate_fallocate(mode: i32, offset: i64, len: i64) -> Result<FallocOp, FallocError> {
    if offset < 0 || len <= 0 {
        return Err(FallocError::InvalidValue);
    }
    let Some(end_signed) = offset.checked_add(len) else {
        return Err(FallocError::FileTooBig);
    };
    if (mode & !FALLOC_FL_SUPPORTED_MASK) != 0 {
        return Err(FallocError::NotSupported);
    }
    let keep_size = (mode & FALLOC_FL_KEEP_SIZE) != 0;
    let punch_hole = (mode & FALLOC_FL_PUNCH_HOLE) != 0;
    let zero_range = (mode & FALLOC_FL_ZERO_RANGE) != 0;
    if punch_hole && !keep_size {
        return Err(FallocError::NotSupported);
    }
    if punch_hole && zero_range {
        return Err(FallocError::InvalidValue);
    }
    let off = offset as u64;
    let length = len as u64;
    let end = end_signed as u64;
    if punch_hole {
        Ok(FallocOp::PunchHole {
            offset: off,
            len: length,
        })
    } else if zero_range {
        Ok(FallocOp::ZeroRange {
            offset: off,
            len: length,
            end,
            keep_size,
        })
    } else {
        Ok(FallocOp::Allocate {
            offset: off,
            len: length,
            end,
            keep_size,
        })
    }
}

/// Validates `copy_file_range(2)` flags (must be zero on Linux).
pub const fn validate_flags(flags: u32) -> Result<(), CopyRangeError> {
    if flags != 0 {
        return Err(CopyRangeError::InvalidValue);
    }
    Ok(())
}

/// Validates a signed file offset pointer value and converts it to `u64`.
pub const fn validate_signed_offset(raw: i64) -> Result<u64, CopyRangeError> {
    if raw < 0 {
        return Err(CopyRangeError::InvalidValue);
    }
    Ok(raw as u64)
}

/// Rejects copying a file descriptor onto itself.
pub const fn reject_same_file(same: bool) -> Result<(), CopyRangeError> {
    if same {
        return Err(CopyRangeError::InvalidValue);
    }
    Ok(())
}

/// Computes the next transfer chunk size bounded by `pipe_capacity`.
#[must_use]
pub const fn chunk_size_for_pipe(pipe_capacity: usize, remaining: usize) -> usize {
    if pipe_capacity < remaining {
        pipe_capacity
    } else {
        remaining
    }
}

/// Advances a file offset without wrapping past `u64::MAX`.
#[must_use]
pub const fn advance_offset(offset: u64, delta: usize) -> u64 {
    offset.saturating_add(delta as u64)
}

/// Resolves an I/O error after `total_written` bytes were already copied.
///
/// Linux returns the partial byte count when forward progress occurred and only
/// surfaces the error when zero bytes were transferred.
pub fn resolve_transfer_error<E>(total_written: usize, err: E) -> Result<usize, E> {
    if total_written > 0 {
        Ok(total_written)
    } else {
        Err(err)
    }
}

/// Tracks committed `splice(2)` transfer progress and endpoint offsets so
/// neither `*off_in` nor `*off_out` ever advances ahead of bytes actually
/// written to the destination descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpliceProgress {
    has_off_in: bool,
    has_off_out: bool,
    in_off: u64,
    out_off: u64,
    total_written: usize,
}

impl SpliceProgress {
    /// Initializes progress tracking with starting offsets for both endpoints.
    #[must_use]
    pub const fn new(has_off_in: bool, has_off_out: bool, in_off: u64, out_off: u64) -> Self {
        Self {
            has_off_in,
            has_off_out,
            in_off,
            out_off,
            total_written: 0,
        }
    }

    /// Returns the committed input offset (never exceeds `initial_in_off + total_written`).
    #[must_use]
    pub const fn in_off(self) -> u64 {
        self.in_off
    }

    /// Returns the committed output offset (never exceeds `initial_out_off + total_written`).
    #[must_use]
    pub const fn out_off(self) -> u64 {
        self.out_off
    }

    /// Returns total bytes committed to the destination descriptor.
    #[must_use]
    pub const fn total_written(self) -> usize {
        self.total_written
    }

    /// Commits `written` bytes actually written to the destination, advancing
    /// explicit offsets and `total_written` together.
    pub const fn record_write(&mut self, written: usize) {
        if self.has_off_in {
            self.in_off = advance_offset(self.in_off, written);
        }
        if self.has_off_out {
            self.out_off = advance_offset(self.out_off, written);
        }
        self.total_written = self.total_written.saturating_add(written);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_flags_offsets_and_same_file() {
        assert_eq!(validate_flags(0), Ok(()));
        assert_eq!(validate_flags(1), Err(CopyRangeError::InvalidValue));
        assert_eq!(validate_signed_offset(0), Ok(0));
        assert_eq!(validate_signed_offset(128), Ok(128));
        assert_eq!(
            validate_signed_offset(-1),
            Err(CopyRangeError::InvalidValue)
        );
        assert_eq!(reject_same_file(false), Ok(()));
        assert_eq!(reject_same_file(true), Err(CopyRangeError::InvalidValue));
    }

    #[test]
    fn chunking_offset_and_partial_progress() {
        assert_eq!(chunk_size_for_pipe(4096, 1024), 1024);
        assert_eq!(chunk_size_for_pipe(4096, 10_000), 4096);
        assert_eq!(advance_offset(u64::MAX - 2, 10), u64::MAX);
        assert_eq!(resolve_transfer_error(0, "io"), Err("io"));
        assert_eq!(resolve_transfer_error(64, "io"), Ok(64));
    }

    #[test]
    fn validates_splice_flags_and_endpoints() {
        assert_eq!(validate_splice_flags(0), Ok(()));
        assert_eq!(validate_splice_flags(SPLICE_F_VALID_MASK), Ok(()));
        assert_eq!(
            validate_splice_flags(0x10),
            Err(CopyRangeError::InvalidValue)
        );
        assert_eq!(
            validate_splice_endpoints(false, false, false, false),
            Err(CopyRangeError::InvalidValue)
        );
        assert_eq!(
            validate_splice_endpoints(true, false, true, false),
            Err(CopyRangeError::SeekPipe)
        );
        assert_eq!(
            validate_splice_endpoints(false, true, false, true),
            Err(CopyRangeError::SeekPipe)
        );
        assert_eq!(validate_splice_endpoints(true, false, false, true), Ok(()));
        assert_eq!(validate_splice_endpoints(false, true, true, false), Ok(()));
        assert_eq!(validate_splice_endpoints(true, true, false, false), Ok(()));
    }

    #[test]
    fn splice_progress_never_overshoots_on_short_write_or_error() {
        let mut p = SpliceProgress::new(true, false, 100, 0);
        // Simulate reading 4096 bytes, then writing only 1024 before error/EOF.
        p.record_write(1024);
        assert_eq!(p.total_written(), 1024);
        assert_eq!(p.in_off(), 1124);
        assert_eq!(p.out_off(), 0);
        // Zero-byte short write leaves offsets untouched.
        p.record_write(0);
        assert_eq!(p.total_written(), 1024);
        assert_eq!(p.in_off(), 1124);

        let mut both = SpliceProgress::new(true, true, u64::MAX - 2, 50);
        both.record_write(10);
        assert_eq!(both.in_off(), u64::MAX);
        assert_eq!(both.out_off(), 60);
        assert_eq!(both.total_written(), 10);
    }

    #[test]
    fn validates_fallocate_modes_and_bounds() {
        assert_eq!(
            validate_fallocate(0, 8, 16),
            Ok(FallocOp::Allocate {
                offset: 8,
                len: 16,
                end: 24,
                keep_size: false,
            })
        );
        assert_eq!(
            validate_fallocate(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 4, 8),
            Ok(FallocOp::PunchHole { offset: 4, len: 8 })
        );
        assert_eq!(
            validate_fallocate(FALLOC_FL_ZERO_RANGE, 0, 32),
            Ok(FallocOp::ZeroRange {
                offset: 0,
                len: 32,
                end: 32,
                keep_size: false,
            })
        );
        assert_eq!(validate_fallocate(0, -1, 8), Err(FallocError::InvalidValue));
        assert_eq!(validate_fallocate(0, 0, 0), Err(FallocError::InvalidValue));
        assert_eq!(
            validate_fallocate(0, i64::MAX, 1),
            Err(FallocError::FileTooBig)
        );
        assert_eq!(
            validate_fallocate(FALLOC_FL_PUNCH_HOLE, 0, 8),
            Err(FallocError::NotSupported)
        );
        assert_eq!(
            validate_fallocate(FALLOC_FL_COLLAPSE_RANGE, 0, 8),
            Err(FallocError::NotSupported)
        );
        assert_eq!(
            validate_fallocate(
                FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE,
                0,
                8
            ),
            Err(FallocError::InvalidValue)
        );
    }

    #[test]
    #[ignore]
    fn bench_copy_range() {
        extern crate std;
        let t0 = std::time::Instant::now();
        let mut p = SpliceProgress::new(true, true, 0, 0);
        for i in 0..500_000usize {
            let chunk =
                chunk_size_for_pipe(core::hint::black_box(65_536), core::hint::black_box(i));
            p.record_write(chunk);
        }
        let us = t0.elapsed().as_micros();
        std::println!(
            "BENCH copy_range_splice_x500k_us={us} total={} in_off={}",
            p.total_written(),
            p.in_off()
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_chunk_size_bounded() {
        let cap: usize = kani::any();
        let rem: usize = kani::any();
        let chunk = chunk_size_for_pipe(cap, rem);
        assert!(chunk <= cap);
        assert!(chunk <= rem);
    }

    #[kani::proof]
    fn kani_advance_offset_monotonic() {
        let off: u64 = kani::any();
        let delta: usize = kani::any();
        assert!(advance_offset(off, delta) >= off);
    }

    #[kani::proof]
    fn kani_splice_flags_and_endpoints_contract() {
        let flags: u32 = kani::any();
        let ok_flags = validate_splice_flags(flags).is_ok();
        assert_eq!(ok_flags, (flags & !SPLICE_F_VALID_MASK) == 0);

        let ip: bool = kani::any();
        let op: bool = kani::any();
        let hoi: bool = kani::any();
        let hoo: bool = kani::any();
        match validate_splice_endpoints(ip, op, hoi, hoo) {
            Ok(()) => assert!((ip || op) && !(ip && hoi) && !(op && hoo)),
            Err(CopyRangeError::InvalidValue) => assert!(!ip && !op),
            Err(CopyRangeError::SeekPipe) => assert!((ip || op) && ((ip && hoi) || (op && hoo))),
        }
    }

    #[kani::proof]
    fn kani_splice_progress_invariants() {
        let has_in: bool = kani::any();
        let has_out: bool = kani::any();
        let init_in: u64 = kani::any();
        let init_out: u64 = kani::any();
        let w1: usize = kani::any();
        let w2: usize = kani::any();
        let mut p = SpliceProgress::new(has_in, has_out, init_in, init_out);
        p.record_write(w1);
        p.record_write(w2);
        let expected_total = w1.saturating_add(w2);
        assert_eq!(p.total_written(), expected_total);
        if has_in {
            assert_eq!(
                p.in_off(),
                init_in.saturating_add(w1 as u64).saturating_add(w2 as u64)
            );
        } else {
            assert_eq!(p.in_off(), init_in);
        }
        if has_out {
            assert_eq!(
                p.out_off(),
                init_out.saturating_add(w1 as u64).saturating_add(w2 as u64)
            );
        } else {
            assert_eq!(p.out_off(), init_out);
        }
    }

    #[kani::proof]
    fn kani_validate_fallocate_contract() {
        let mode: i32 = kani::any();
        let offset: i64 = kani::any();
        let len: i64 = kani::any();
        match validate_fallocate(mode, offset, len) {
            Ok(op) => {
                assert!(offset >= 0 && len > 0);
                assert!(offset.checked_add(len).is_some());
                assert_eq!(mode & !FALLOC_FL_SUPPORTED_MASK, 0);
                match op {
                    FallocOp::Allocate {
                        offset: o,
                        len: l,
                        end,
                        keep_size,
                    } => {
                        assert_eq!(o, offset as u64);
                        assert_eq!(l, len as u64);
                        assert_eq!(end, (offset + len) as u64);
                        assert_eq!(keep_size, (mode & FALLOC_FL_KEEP_SIZE) != 0);
                    }
                    FallocOp::PunchHole { offset: o, len: l } => {
                        assert_eq!(o, offset as u64);
                        assert_eq!(l, len as u64);
                        assert_ne!(mode & FALLOC_FL_PUNCH_HOLE, 0);
                        assert_ne!(mode & FALLOC_FL_KEEP_SIZE, 0);
                        assert_eq!(mode & FALLOC_FL_ZERO_RANGE, 0);
                    }
                    FallocOp::ZeroRange {
                        offset: o,
                        len: l,
                        end,
                        keep_size,
                    } => {
                        assert_eq!(o, offset as u64);
                        assert_eq!(l, len as u64);
                        assert_eq!(end, (offset + len) as u64);
                        assert_ne!(mode & FALLOC_FL_ZERO_RANGE, 0);
                        assert_eq!(mode & FALLOC_FL_PUNCH_HOLE, 0);
                        assert_eq!(keep_size, (mode & FALLOC_FL_KEEP_SIZE) != 0);
                    }
                }
            }
            Err(FallocError::InvalidValue) => {
                assert!(
                    offset < 0
                        || len <= 0
                        || ((mode & FALLOC_FL_PUNCH_HOLE) != 0
                            && (mode & FALLOC_FL_ZERO_RANGE) != 0)
                );
            }
            Err(FallocError::FileTooBig) => {
                assert!(offset >= 0 && len > 0 && offset.checked_add(len).is_none());
            }
            Err(FallocError::NotSupported) => {
                assert!(
                    (mode & !FALLOC_FL_SUPPORTED_MASK) != 0
                        || ((mode & FALLOC_FL_PUNCH_HOLE) != 0
                            && (mode & FALLOC_FL_KEEP_SIZE) == 0)
                );
            }
        }
    }
}
