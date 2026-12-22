//! Pure-safe `#![no_std]` CephFS/RADOS client and MON/OSD/MDS server daemons.
//!
//! All wire messages use `msgr2` framing protected by Castagnoli CRC32C.
//! Placement uses deterministic failure-domain-aware CRUSH selection.
//! Cluster maps advance strictly through `MON` strict-majority quorum.
//! Object writes commit through `OSD` replication logs under epoch fencing.
//! POSIX namespace operations enforce `MDS` capability revocation coherence.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cluster;
pub mod crc32c;
pub mod crush;
pub mod mds;
pub mod mon;
pub mod msgr2;
pub mod osd;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(kani)]
mod kani_proofs;

/// Unified error type returned across all `fs-ceph` layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CephError {
    /// Wire buffer shorter than expected header, segment, or epilogue.
    Truncated,
    /// Invalid `msgr2` banner, tag, alignment, or segment count.
    InvalidFrame,
    /// Frame exceeds configured maximum payload size.
    FrameTooLarge,
    /// Header, segment, or object CRC32C mismatch.
    CrcMismatch,
    /// Requested `pool_size` or CRUSH cluster has zero eligible OSDs.
    NoEligibleOsd,
    /// `MON` quorum rejected an update due to mismatched `fsid`.
    FsidMismatch,
    /// Operation or map epoch is older than committed epoch.
    StaleEpoch,
    /// `MON` or `OSD` operation failed to achieve strict-majority quorum.
    NoQuorum,
    /// Duplicate vote or replica acknowledgment from the same node.
    DuplicateAck,
    /// Target object, inode, or node does not exist.
    NotFound,
    /// Target inode or object already exists.
    AlreadyExists,
    /// Expected a directory inode.
    NotDirectory,
    /// Expected a regular file inode.
    IsDirectory,
    /// Attempted to remove a non-empty directory.
    DirectoryNotEmpty,
    /// Invalid path component, filename, or client identifier.
    InvalidArgument,
    /// Client attempted an operation without the required capability lease.
    PermissionDenied,
    /// Capacity limit reached (inodes, logs, nodes, or frame segments).
    CapacityExceeded,
    /// Byte offset or length arithmetic overflowed.
    Overflow,
    /// Client is not currently mounted.
    NotMounted,
}
