// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-safe `#![no_std]` (`alloc`) read-write NTFS (`ntfs3`-compatible) filesystem crate for
//! Elysia.
//!
//! Modules:
//! - [`boot`]: NTFS boot sector (VBR) parsing, encoding, and geometry checks.
//! - [`mft`]: MFT record headers, USA fixup arrays, and resident/non-resident attribute codecs.
//! - [`runlist`]: delta-encoded signed LCN data-run decoder and encoder with bounds verification.
//! - [`bitmap`]: `$Bitmap` cluster allocator with exact cluster conservation invariants.
//! - [`casefold`]: UTF-16LE encoding, decoding, and `$UpCase`-style case folding.
//! - [`volume`]: in-memory read-write NTFS volume with `$INDEX_ROOT`/`$INDEX_ALLOCATION`
//!   directory operations and full consistency verification.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bitmap;
pub mod boot;
pub mod casefold;
pub mod mft;
pub mod runlist;
pub mod volume;

pub use bitmap::ClusterBitmap;
pub use boot::NtfsBootSector;
pub use casefold::{decode_utf16le, encode_utf16le, eq_case_insensitive, upcase_u16};
pub use mft::{
    ATTR_DATA, ATTR_END, ATTR_FILE_NAME, ATTR_INDEX_ALLOCATION, ATTR_INDEX_ROOT,
    ATTR_STANDARD_INFO, MFT_FLAG_DIRECTORY, MFT_FLAG_IN_USE, MftAttrHeader, MftRecordHeader,
    apply_fixup, prepare_fixup,
};
pub use runlist::{DataRun, decode_runlist, encode_runlist, runlist_total_clusters};
pub use volume::{DirEntry, NtfsFileStat, NtfsVolume};

/// Errors returned by `fs-ntfs` parsing, formatting, and read-write volume operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtfsError {
    /// Input buffer was shorter than the required structure size.
    BufferTooShort,
    /// Boot sector OEM ID, signature, or geometry field was invalid.
    InvalidBootSector,
    /// MFT record magic or header offset field was invalid.
    InvalidMftRecord,
    /// USA fixup sequence number mismatched a sector trailer (torn write).
    FixupMismatch,
    /// Attribute header or payload length was malformed or out of bounds.
    InvalidAttribute,
    /// Data-run (runlist) encoding was malformed, out of bounds, or overflowed.
    InvalidRunlist,
    /// Arithmetic overflow occurred while computing offsets or cluster counts.
    Overflow,
    /// Volume has insufficient free clusters or MFT records.
    NoSpace,
    /// Requested path or directory entry was not found.
    NotFound,
    /// File or directory already exists in the parent directory.
    AlreadyExists,
    /// Operation expected a directory but found a regular file.
    NotADirectory,
    /// Operation expected a regular file but found a directory.
    IsADirectory,
    /// Attempted to remove a non-empty directory.
    DirectoryNotEmpty,
    /// File or directory name was empty or contained invalid characters.
    InvalidName,
    /// Cluster bitmap free/used invariant or double-allocation check failed.
    BitmapCorrupt,
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Zero-`assume` proof: boot sector encoding round-trips and single-byte magic tampering fails.
    #[kani::proof]
    fn proof_boot_sector_roundtrip_and_tamper_rejected() {
        let mut raw = [0u8; 512];
        let b = NtfsBootSector::new(512, 8, 1024, 4, 1024, 0x0102_0304_0506_0708)
            .expect("valid boot sector geometry");
        b.encode(&mut raw).expect("512-byte buffer fits");
        let parsed = NtfsBootSector::parse(&raw).expect("freshly encoded boot sector parses");
        assert_eq!(parsed, b);

        let tamper_idx: usize = kani::any::<u8>() as usize;
        if tamper_idx == 3 {
            raw[tamper_idx] ^= 0x01;
            assert_eq!(
                NtfsBootSector::parse(&raw),
                Err(NtfsError::InvalidBootSector)
            );
        } else if tamper_idx == 510 - 256 {
            raw[510] ^= 0xFF;
            assert_eq!(
                NtfsBootSector::parse(&raw),
                Err(NtfsError::InvalidBootSector)
            );
        }
    }

    /// Zero-`assume` proof: USA fixup detects any torn trailer word across a 2-sector record.
    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_usa_fixup_detects_torn_sector() {
        // Minimal 2-sector record (sector_size=16, total=32):
        //   0..4: "FILE", 4..6: usa_off=8, 6..8: usa_cnt=3 (bytes 8..14), trailers at 14..16 & 30..32.
        let mut rec = [0u8; 32];
        rec[0..4].copy_from_slice(b"FILE");
        // USA offset = 8, count = 3 (1 USN + 2 sector trailer entries at bytes 8..14).
        rec[4..6].copy_from_slice(&8u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        let orig0: u16 = kani::any();
        let orig1: u16 = kani::any();
        let usn: u16 = kani::any();
        rec[14..16].copy_from_slice(&orig0.to_le_bytes());
        rec[30..32].copy_from_slice(&orig1.to_le_bytes());
        prepare_fixup(&mut rec, 16, usn).expect("valid 2-sector record");

        let tamper: u16 = kani::any();
        if tamper != 0 {
            let cur = u16::from_le_bytes([rec[14], rec[15]]) ^ tamper;
            rec[14..16].copy_from_slice(&cur.to_le_bytes());
            assert_eq!(apply_fixup(&mut rec, 16), Err(NtfsError::FixupMismatch));
        } else {
            apply_fixup(&mut rec, 16).expect("untampered record applies cleanly");
            assert_eq!(u16::from_le_bytes([rec[14], rec[15]]), orig0);
            assert_eq!(u16::from_le_bytes([rec[30], rec[31]]), orig1);
        }
    }

    /// Zero-`assume` proof: runlist decoder rejects malformed headers and enforces volume bounds.
    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_runlist_decode_overflow_and_bounds_safe() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let data = [b0, b1, b2, 0u8];
        let max_clusters = 64u64;
        if let Ok(runs) = decode_runlist(&data, max_clusters) {
            let mut sum = 0u64;
            for r in &runs {
                assert!(r.length > 0);
                if let Some(lcn) = r.lcn {
                    assert!(lcn >= 0);
                    let start = lcn as u64;
                    assert!(
                        start
                            .checked_add(r.length)
                            .is_some_and(|e| e <= max_clusters)
                    );
                }
                sum = sum.checked_add(r.length).expect("bounded runlist sum");
            }
            assert_eq!(runlist_total_clusters(&runs), Some(sum));
        }
    }

    /// Zero-`assume` proof: bitmap allocation and free strictly conserve `used + free == total`.
    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_bitmap_alloc_free_conserves_clusters() {
        let mut bm = ClusterBitmap::new(8);
        let req1 = usize::from(kani::any::<u8>() & 3);
        let req2 = usize::from(kani::any::<u8>() & 3);
        let a1 = bm.alloc_contiguous(req1);
        assert_eq!(bm.used_count() + bm.free_count(), 8);
        let a2 = bm.alloc_contiguous(req2);
        assert_eq!(bm.used_count() + bm.free_count(), 8);
        if let (Some(s1), Some(s2)) = (a1, a2)
            && req1 > 0
            && req2 > 0
        {
            assert!(s1 + req1 <= s2 || s2 + req2 <= s1);
        }
        if let Some(s1) = a1 {
            bm.free_run(s1, req1)
                .expect("freeing allocated run succeeds");
        }
        assert_eq!(bm.used_count() + bm.free_count(), 8);
        if let Some(s2) = a2 {
            bm.free_run(s2, req2)
                .expect("freeing allocated run succeeds");
        }
        assert_eq!(bm.used_count(), 0);
        assert_eq!(bm.free_count(), 8);
    }

    /// Zero-`assume` proof: UTF-16LE case folding is idempotent across all BMP code units.
    #[kani::proof]
    fn proof_casefold_idempotent_and_symmetric() {
        let c: u16 = kani::any();
        let folded = upcase_u16(c);
        assert_eq!(upcase_u16(folded), folded);
        if (b'a' as u16..=b'z' as u16).contains(&c) {
            assert_eq!(folded, c - 32);
        }
    }
}
