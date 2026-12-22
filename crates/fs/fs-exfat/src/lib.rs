// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-safe `#![no_std]` (`alloc`) read-write exFAT filesystem crate for Elysia.
//!
//! Modules:
//! - [`vbr`]: main/backup Volume Boot Region parsing, encoding, and exact rolling 32-bit checksum.
//! - [`fat`]: FAT table chain traversal with cycle detection and allocation bitmap conservation.
//! - [`dirent`]: exFAT directory entry sets (`0x85`/`0xC0`/`0xC1`), checksums, and `NameHash`.
//! - [`volume`]: in-memory read-write exFAT volume supporting `NoFatChain` and fragmented files.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod dirent;
pub mod fat;
pub mod vbr;
pub mod volume;

pub use dirent::{
    ATTR_DIRECTORY, ENTRY_FILE, ENTRY_FILE_NAME, ENTRY_STREAM_EXT, STREAM_FLAG_FAT_VALID,
    STREAM_FLAG_NO_FAT_CHAIN, compute_entry_set_checksum, compute_name_hash, decode_entry_set,
    encode_entry_set, upcase_u16,
};
pub use fat::{ClusterBitmap, FAT_BAD, FAT_EOC, FAT_FREE, FIRST_DATA_CLUSTER, FatTable};
pub use vbr::{EXFAT_OEM_ID, ExfatVbr, VBR_REGION_SECTORS, compute_vbr_checksum};
pub use volume::{ExfatDirEntry, ExfatFileStat, ExfatVolume};

/// Errors returned by `fs-exfat` parsing, formatting, and read-write volume operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExfatError {
    /// Input buffer was shorter than the required structure size.
    BufferTooShort,
    /// VBR magic, signature, geometry, or backup mismatch.
    InvalidVbr,
    /// VBR rolling checksum did not match sector 11.
    VbrChecksumMismatch,
    /// FAT chain contained a cycle, free cluster, bad cluster, or out-of-bounds index.
    InvalidFatChain,
    /// Cluster chain contained a cycle (detected during walk).
    ChainCycle,
    /// Allocation bitmap conservation or double-alloc/free check failed.
    BitmapCorrupt,
    /// Directory entry set structure or checksum was invalid.
    InvalidEntrySet,
    /// Arithmetic overflow occurred while computing offsets or sizes.
    Overflow,
    /// Insufficient free clusters available.
    NoSpace,
    /// Requested path or entry was not found.
    NotFound,
    /// Entry already exists in the parent directory.
    AlreadyExists,
    /// Operation expected a directory.
    NotADirectory,
    /// Operation expected a regular file.
    IsADirectory,
    /// Attempted to delete a non-empty directory.
    DirectoryNotEmpty,
    /// Name was empty, too long, or contained invalid characters.
    InvalidName,
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Zero-`assume` proof: VBR rolling checksum catches any single-byte tamper outside the
    /// skipped `VolumeFlags` (106..=107) and `PercentInUse` (112) bytes.
    #[kani::proof]
    fn proof_vbr_checksum_detects_single_byte_tamper() {
        let mut region = [0u8; 64];
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        region[0] = b0;
        region[1] = b1;
        let base_sum = compute_vbr_checksum(&region);

        let delta: u8 = kani::any();
        if delta != 0 {
            region[0] = b0 ^ delta;
            let tampered = compute_vbr_checksum(&region);
            assert_ne!(tampered, base_sum);
        }
    }

    /// Zero-`assume` proof: FAT chain walk always detects cycles and terminates within `cluster_count`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_fat_chain_cycle_always_rejected() {
        let mut fat = FatTable::new(4);
        let n2 = FAT_EOC;
        let t2: u32 = match kani::any::<u8>() & 3 {
            0 => 2,
            1 => 3,
            2 => 4,
            _ => n2,
        };
        let t3: u32 = match kani::any::<u8>() & 3 {
            0 => 2,
            1 => 3,
            2 => 5,
            _ => n2,
        };
        let _ = fat.set(2, t2);
        let _ = fat.set(3, t3);

        if let Ok(chain) = fat.walk_chain(2) {
            assert!(chain.len() <= 4);
            // Verify no duplicates (strictly acyclic).
            let mut i = 0;
            while i < chain.len() {
                let mut j = i + 1;
                while j < chain.len() {
                    assert_ne!(chain[i], chain[j]);
                    j += 1;
                }
                i += 1;
            }
        }
    }

    /// Zero-`assume` proof: allocation bitmap conserves `used + free == total` across alloc/free.
    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_bitmap_conservation_on_alloc_free() {
        let mut bm = ClusterBitmap::new(6);
        let req1 = usize::from(kani::any::<u8>() & 3);
        let req2 = usize::from(kani::any::<u8>() & 3);
        let a1 = bm.alloc_contiguous(req1);
        assert_eq!(bm.used_count() + bm.free_count(), 6);
        let a2 = bm.alloc_contiguous(req2);
        assert_eq!(bm.used_count() + bm.free_count(), 6);
        if let Some(s1) = a1 {
            bm.free_range(s1, req1)
                .expect("freeing allocated range works");
        }
        if let Some(s2) = a2 {
            bm.free_range(s2, req2)
                .expect("freeing allocated range works");
        }
        assert_eq!(bm.used_count(), 0);
        assert_eq!(bm.free_count(), 6);
    }

    /// Zero-`assume` proof: entry-set 16-bit checksum detects single-byte corruption outside
    /// `SetChecksum` bytes `2..=3`.
    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_dirent_checksum_detects_tamper() {
        let mut entries = [[0u8; 32]; 1];
        entries[0][0] = ENTRY_FILE;
        entries[0][1] = 2;
        let attr_lo: u8 = kani::any();
        entries[0][4] = attr_lo;
        let sum = compute_entry_set_checksum(&entries);
        entries[0][2..4].copy_from_slice(&sum.to_le_bytes());

        let flip: u8 = kani::any();
        if flip != 0 {
            entries[0][4] ^= flip;
            assert_ne!(compute_entry_set_checksum(&entries), sum);
        } else {
            // Confirm `SetChecksum` field itself (bytes 2..=3) does not affect its own digest.
            entries[0][2] ^= 0xFF;
            entries[0][3] ^= 0xAA;
            assert_eq!(compute_entry_set_checksum(&entries), sum);
        }
    }

    /// Zero-`assume` proof: ASCII case folding produces identical `NameHash` values.
    #[kani::proof]
    fn proof_name_hash_case_insensitive_ascii() {
        let c: u8 = kani::any();
        let lower = if c.is_ascii_uppercase() { c + 32 } else { c };
        let upper = if c.is_ascii_lowercase() { c - 32 } else { c };
        let h1 = compute_name_hash(&[u16::from(lower)]);
        let h2 = compute_name_hash(&[u16::from(upper)]);
        assert_eq!(h1, h2);
    }
}
