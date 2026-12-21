//! Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` wire and on-disk protocol
//! codecs for AHCI, USB Attached SCSI (`UAS`), and Btrfs for Elysia.
//!
//! Aligned with Linux `v7.4` (`drivers/ata/ahci.h`, `include/linux/usb/uas.h`,
//! and `include/uapi/linux/btrfs_tree.h`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ahci;
pub mod btrfs;
pub mod uas;

#[cfg(kani)]
mod kani_proofs;

/// Common validation error for storage wire/on-disk codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageProtoError {
    /// Input buffer shorter than required header or record length.
    BufferTooShort,
    /// Invalid magic value or unexpected IU identifier.
    InvalidMagic,
    /// Invalid field alignment, power-of-2 requirement, or bounded size.
    InvalidGeometry,
    /// Integer overflow computing byte offset or cumulative transfer size.
    Overflow,
    /// Duplicate/overlapped command tag already active.
    OverlappedTag,
    /// Unknown or inactive command tag.
    UnknownTag,
    /// Tag table or slot capacity exhausted.
    Full,
}
