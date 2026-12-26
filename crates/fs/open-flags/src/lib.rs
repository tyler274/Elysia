//! Pure-safe open-file status flag (`F_SETFL`) merging helpers.
//!
//! Ensures immutable open flags (access mode, `PIDFD_THREAD` / `O_EXCL`,
//! `O_LARGEFILE`) are never clobbered when userspace calls `fcntl(F_SETFL)`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Merges `requested` bits into `current`, updating only the bits in `mutable`.
#[must_use]
pub const fn merge_status_flags(current: u32, requested: u32, mutable: u32) -> u32 {
    (current & !mutable) | (requested & mutable)
}

/// POSIX access-mode bitmask (`O_RDONLY | O_WRONLY | O_RDWR`).
pub const O_ACCMODE_MASK: u32 = 0o3;

/// Returns `true` if `current` and `requested` agree on all immutable bits.
#[must_use]
pub const fn immutable_bits_preserved(before: u32, after: u32, mutable: u32) -> bool {
    (before & !mutable) == (after & !mutable)
}

/// Branchlessly extracts the POSIX access-mode bits (`O_RDONLY`/`O_WRONLY`/`O_RDWR`).
#[must_use]
pub const fn extract_access_mode(flags: u32) -> u32 {
    flags & O_ACCMODE_MASK
}

/// Returns `true` when `before` and `after` disagree on any immutable bit.
#[must_use]
pub const fn has_immutable_conflict(before: u32, after: u32, mutable: u32) -> bool {
    ((before ^ after) & !mutable) != 0
}

/// Merges status flags element-wise across equally sized slices.
///
/// Processes `min(dst.len(), min(current.len(), requested.len()))` entries
/// and returns the number of entries written.
pub fn merge_status_flags_batch(
    dst: &mut [u32],
    current: &[u32],
    requested: &[u32],
    mutable: u32,
) -> usize {
    let n = dst.len().min(current.len()).min(requested.len());
    let inv = !mutable;
    for i in 0..n {
        dst[i] = (current[i] & inv) | (requested[i] & mutable);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    const O_APPEND: u32 = 0o2000;
    const O_NONBLOCK: u32 = 0o4000;
    const O_LARGEFILE: u32 = 0o100000;
    const O_RDWR: u32 = 0o2;
    const MUTABLE: u32 = O_APPEND | O_NONBLOCK;

    #[test]
    fn merges_only_mutable_bits() {
        let cur = O_RDWR | O_APPEND | O_LARGEFILE;
        let next = merge_status_flags(cur, O_NONBLOCK, MUTABLE);
        assert_eq!(next, O_RDWR | O_NONBLOCK | O_LARGEFILE);
        assert!(immutable_bits_preserved(cur, next, MUTABLE));
    }

    #[test]
    fn clears_mutable_bits_when_omitted() {
        let cur = O_RDWR | O_APPEND | O_NONBLOCK;
        let next = merge_status_flags(cur, O_LARGEFILE, MUTABLE);
        assert_eq!(next, O_RDWR);
        assert!(immutable_bits_preserved(cur, next, MUTABLE));
    }

    #[test]
    fn detects_immutable_bit_change() {
        assert!(!immutable_bits_preserved(O_RDWR, O_LARGEFILE, MUTABLE));
        assert!(has_immutable_conflict(O_RDWR, O_LARGEFILE, MUTABLE));
        assert!(!has_immutable_conflict(
            O_RDWR | O_APPEND,
            O_RDWR | O_NONBLOCK,
            MUTABLE
        ));
        assert_eq!(extract_access_mode(O_RDWR | O_APPEND), O_RDWR);
    }

    #[test]
    fn batch_merge_matches_scalar() {
        let cur = [O_RDWR | O_APPEND, O_LARGEFILE | O_NONBLOCK];
        let req = [O_NONBLOCK, O_APPEND | O_RDWR];
        let mut dst = [0u32; 2];
        assert_eq!(merge_status_flags_batch(&mut dst, &cur, &req, MUTABLE), 2);
        for i in 0..2 {
            assert_eq!(dst[i], merge_status_flags(cur[i], req[i], MUTABLE));
            assert!(immutable_bits_preserved(cur[i], dst[i], MUTABLE));
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_merge_status_flags_preserves_immutable() {
        let current: u32 = kani::any();
        let requested: u32 = kani::any();
        let mutable: u32 = kani::any();
        let out = merge_status_flags(current, requested, mutable);
        assert!(immutable_bits_preserved(current, out, mutable));
        assert!(!has_immutable_conflict(current, out, mutable));
        assert_eq!(out & mutable, requested & mutable);
    }
}
