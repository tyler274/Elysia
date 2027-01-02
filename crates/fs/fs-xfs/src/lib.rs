//! Pure-safe, `#![no_std]`-compatible read/write XFS v5 filesystem for Elysia.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod ag;
pub mod block_dev;
pub mod btree;
pub mod crc32c;
pub mod dir;
pub mod dir2;
pub mod disk_fs;
pub mod extent;
pub mod fs;
pub mod inode;
pub mod log;
pub mod recovery;
pub mod sb;
pub mod xattr;
pub mod xlog;

#[cfg(any(kani, test))]
mod kani_proofs;

/// Errors returned by XFS v5 parsing, validation, and read/write operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XfsError {
    /// Input buffer was shorter than the required on-disk structure.
    BufferTooShort,
    /// Magic number did not match the expected XFS v5 structure.
    BadMagic,
    /// Superblock or inode version is unsupported (only XFS v5 / inode v3).
    UnsupportedVersion,
    /// Header CRC32C checksum failed verification.
    BadCrc,
    /// Geometric parameter (block size, sector size, AG size/count) is invalid.
    InvalidGeometry,
    /// Extent overlaps an existing extent or exceeds filesystem bounds.
    ExtentOverlap,
    /// Free-block accounting invariant violated.
    ConservationViolation,
    /// Allocation group or inode table exhausted.
    NoSpace,
    /// Target file or directory entry was not found.
    NotFound,
    /// Entry with the same name already exists.
    AlreadyExists,
    /// Operation expected a directory but found a non-directory (or vice versa).
    InvalidFileType,
    /// Directory is not empty on unlink/rmdir.
    NotEmpty,
    /// Invalid file or directory name (empty, `/`, NUL, or too long).
    InvalidName,
    /// Integer overflow while computing offsets or sizes.
    Overflow,
    /// Journal log record failed framing, LSN ordering, or CRC32C checks.
    InvalidLogRecord,
}

/// Computes the shared NVMe flash block and write-alignment policy for XFS.
pub fn flash_block_policy(
    geo: fs_flash_tier::NvmeFlashGeometry,
) -> core::result::Result<fs_flash_tier::FsBlockPolicy, fs_flash_tier::FlashError> {
    geo.policy_for(fs_flash_tier::FsKind::Xfs)
}

#[cfg(test)]
mod flash_tier_tests {
    use super::flash_block_policy;
    use fs_flash_tier::{NVME_NSFEAT_OPTPERF, NvmeFlashGeometry};

    #[test]
    fn xfs_uses_shared_flash_tier_policy() {
        let geo = NvmeFlashGeometry::from_identify_ns(12, 3, NVME_NSFEAT_OPTPERF).unwrap();
        let pol = flash_block_policy(geo).unwrap();
        assert!(pol.block_shift >= 12);
        assert!(pol.write_align_bytes >= 16_384);
    }
}
