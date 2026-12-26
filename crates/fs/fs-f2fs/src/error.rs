//! Error types for the clean-room F2FS implementation.

use core::fmt;

/// Result alias for F2FS operations.
pub type Result<T> = core::result::Result<T, F2fsError>;

/// Errors returned by F2FS parsing, validation, and read/write operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum F2fsError {
    /// Input slice is shorter than required by the on-disk layout.
    BufferTooShort,
    /// Superblock or metadata magic constant did not match.
    InvalidMagic,
    /// Invalid block size (only 4096-byte blocks are supported).
    InvalidBlockSize,
    /// Superblock geometry is inconsistent or out of bounds.
    InvalidGeometry,
    /// Neither primary nor backup superblock is valid.
    InvalidSuperblock,
    /// CRC32 checksum mismatch on superblock, checkpoint, or inode.
    ChecksumMismatch,
    /// Checkpoint header or footer validation failed.
    InvalidCheckpoint,
    /// Neither ping-pong checkpoint pack passed validation.
    NoValidCheckpoint,
    /// NAT entry or block address is out of bounds or invalid.
    InvalidNat,
    /// SIT entry or valid-block bitmap is inconsistent.
    InvalidSit,
    /// SSA summary block or segment index is invalid.
    InvalidSsa,
    /// Node block header/footer/fields are invalid.
    InvalidNode,
    /// Detected cycle or excessive depth while walking node/recovery chains.
    NodeCycle,
    /// Directory entry block, slot count, or bitmap is malformed.
    InvalidDentry,
    /// Extended attribute block or entry is malformed or overflows bounds.
    InvalidXattr,
    /// Requested file, directory, or xattr was not found.
    NotFound,
    /// Target path or xattr already exists.
    AlreadyExists,
    /// Expected a non-directory entry.
    IsDirectory,
    /// Expected a directory entry.
    NotADirectory,
    /// Directory still contains entries other than `.` and `..`.
    DirectoryNotEmpty,
    /// Invalid file or directory name (empty, too long, `/`, NUL, or invalid UTF-8).
    InvalidName,
    /// No free blocks, segments, or node IDs remain.
    NoSpace,
    /// Attempted write operation on a read-only mount.
    ReadOnly,
    /// Arithmetic overflow or out-of-range block/byte offset.
    BoundsOverflow,
    /// Underlying block device returned an I/O error.
    IoError,
    /// Data block or recovery payload failed integrity checks.
    CorruptData,
    /// Detected all-ones (`0xFF`) or all-zeros poisoned flash read.
    PoisonedRead,
    /// Feature or layout variant is not supported.
    Unsupported,
}

impl fmt::Display for F2fsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BufferTooShort => "f2fs: buffer too short",
            Self::InvalidMagic => "f2fs: invalid magic",
            Self::InvalidBlockSize => "f2fs: invalid block size",
            Self::InvalidGeometry => "f2fs: invalid geometry",
            Self::InvalidSuperblock => "f2fs: invalid superblock",
            Self::ChecksumMismatch => "f2fs: checksum mismatch",
            Self::InvalidCheckpoint => "f2fs: invalid checkpoint",
            Self::NoValidCheckpoint => "f2fs: no valid checkpoint",
            Self::InvalidNat => "f2fs: invalid NAT entry",
            Self::InvalidSit => "f2fs: invalid SIT entry",
            Self::InvalidSsa => "f2fs: invalid SSA entry",
            Self::InvalidNode => "f2fs: invalid node block",
            Self::NodeCycle => "f2fs: node or recovery chain cycle",
            Self::InvalidDentry => "f2fs: invalid directory entry",
            Self::InvalidXattr => "f2fs: invalid xattr entry",
            Self::NotFound => "f2fs: not found",
            Self::AlreadyExists => "f2fs: already exists",
            Self::IsDirectory => "f2fs: is a directory",
            Self::NotADirectory => "f2fs: not a directory",
            Self::DirectoryNotEmpty => "f2fs: directory not empty",
            Self::InvalidName => "f2fs: invalid name",
            Self::NoSpace => "f2fs: no space left",
            Self::ReadOnly => "f2fs: read-only filesystem",
            Self::BoundsOverflow => "f2fs: bounds overflow",
            Self::IoError => "f2fs: block device I/O error",
            Self::CorruptData => "f2fs: corrupt data",
            Self::PoisonedRead => "f2fs: poisoned flash read",
            Self::Unsupported => "f2fs: unsupported feature",
        })
    }
}
