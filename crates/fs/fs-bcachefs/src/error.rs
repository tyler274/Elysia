//! Error types for the clean-room `fs-bcachefs` implementation.

/// Result alias for `fs-bcachefs` operations.
pub type Result<T> = core::result::Result<T, BchError>;

/// Errors returned by bcachefs parsing, validation, and RW filesystem operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BchError {
    /// Device block size is not 4096 bytes.
    InvalidBlockSize,
    /// Input buffer is shorter than required by the structure layout.
    BufferTooShort,
    /// Read returned poisoned all-`0xFF` or all-`0x00` bytes.
    PoisonedRead,
    /// Superblock magic UUID does not match bcachefs.
    InvalidMagic,
    /// CRC32C or metadata checksum mismatch.
    ChecksumMismatch,
    /// Superblock header failed structural validation.
    InvalidSuperblock,
    /// Superblock geometry or layout offset table is invalid.
    InvalidGeometry,
    /// Superblock TLV field length or alignment is invalid.
    InvalidField,
    /// Journal entry header, magic, or sequence number is invalid.
    InvalidJournal,
    /// Btree node header, level, or key ordering is invalid.
    InvalidBtree,
    /// Bkey framing, size, or payload length is invalid.
    InvalidKey,
    /// Bucket index, generation, or sector count invariant failed.
    InvalidBucket,
    /// Inode record is missing or malformed.
    InvalidInode,
    /// Directory entry record is invalid.
    InvalidDentry,
    /// Extended attribute record or namespace is invalid.
    InvalidXattr,
    /// File or directory name violates POSIX/bcachefs constraints.
    InvalidName,
    /// Target object does not exist.
    NotFound,
    /// Target name or key already exists.
    AlreadyExists,
    /// Operation expected a non-directory object.
    IsDirectory,
    /// Operation expected a directory object.
    NotADirectory,
    /// Directory cannot be removed because it still contains entries.
    DirectoryNotEmpty,
    /// Mutating operation attempted on a read-only mount.
    ReadOnly,
    /// No free buckets or inode numbers remain.
    NoSpace,
    /// Integer arithmetic overflowed or exceeded bounds.
    BoundsOverflow,
    /// Requested feature or layout variant is unsupported.
    Unsupported,
    /// Cycle or excessive depth detected in btree, journal, or rename walk.
    NodeCycle,
    /// On-disk metadata failed consistency verification.
    CorruptData,
    /// Underlying block device I/O error.
    IoError,
}
