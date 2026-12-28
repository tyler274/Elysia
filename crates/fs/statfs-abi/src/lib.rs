//! Pure-safe Linux `asm-generic/statfs.h` 64-bit ABI layout constants and
//! `f_frsize`/`f_fsid` normalization helpers (`statfs(2)` / `fstatfs(2)`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Size in bytes of Linux 64-bit `struct statfs`.
pub const STATFS_SIZE_BYTES: usize = 120;
/// Alignment in bytes of Linux 64-bit `struct statfs`.
pub const STATFS_ALIGN_BYTES: usize = 8;
/// Byte offset of `f_type`.
pub const STATFS_OFF_TYPE: usize = 0;
/// Byte offset of `f_bsize`.
pub const STATFS_OFF_BSIZE: usize = 8;
/// Byte offset of `f_blocks`.
pub const STATFS_OFF_BLOCKS: usize = 16;
/// Byte offset of `f_fsid`.
pub const STATFS_OFF_FSID: usize = 56;
/// Byte offset of `f_namelen`.
pub const STATFS_OFF_NAMELEN: usize = 64;
/// Byte offset of `f_flags`.
pub const STATFS_OFF_FLAGS: usize = 80;
/// Byte offset of `f_spare`.
pub const STATFS_OFF_SPARE: usize = 88;

/// Returns `fragment_size` when non-zero, otherwise falls back to `block_size`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == if fragment_size == 0 { block_size } else { fragment_size }
))]
#[must_use]
pub const fn normalize_frsize(block_size: u64, fragment_size: u64) -> u64 {
    if fragment_size == 0 {
        block_size
    } else {
        fragment_size
    }
}

/// Splits a 64-bit filesystem ID into Linux's `f_fsid.val: [i32; 2]` pair.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret[0] == id as i32,
        ret[1] == (id >> 32) as i32,
))]
#[must_use]
pub const fn split_fsid_i32(id: u64) -> [i32; 2] {
    [id as i32, (id >> 32) as i32]
}

/// Joins Linux's `f_fsid.val: [i32; 2]` pair back into a 64-bit filesystem ID.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == ((((words[1] as u32) as u64) << 32) | ((words[0] as u32) as u64)),
))]
#[must_use]
pub const fn join_fsid_i32(words: [i32; 2]) -> u64 {
    (((words[1] as u32) as u64) << 32) | ((words[0] as u32) as u64)
}

/// Platform-independent filesystem statistics encoded into Linux `struct statfs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatFsInput {
    /// Filesystem magic constant (`f_type`).
    pub magic: u64,
    /// Optimal transfer block size (`f_bsize`).
    pub block_size: u64,
    /// Total data blocks (`f_blocks`).
    pub blocks: u64,
    /// Free blocks (`f_bfree`).
    pub blocks_free: u64,
    /// Free blocks available to unprivileged users (`f_bavail`).
    pub blocks_available: u64,
    /// Total inode count (`f_files`).
    pub files: u64,
    /// Free inode count (`f_ffree`).
    pub files_free: u64,
    /// 64-bit filesystem identifier (`f_fsid`).
    pub id: u64,
    /// Maximum filename length (`f_namelen`).
    pub name_length: u64,
    /// Fragment size (`f_frsize`, falls back to `block_size` when zero).
    pub fragment_size: u64,
    /// Mount flags (`f_flags`).
    pub flags: u64,
}

/// Encodes [`StatFsInput`] into the 120-byte Linux 64-bit `struct statfs` wire layout.
#[must_use]
pub const fn encode_statfs(inp: StatFsInput) -> [u8; STATFS_SIZE_BYTES] {
    let mut out = [0u8; STATFS_SIZE_BYTES];
    let fsid = split_fsid_i32(inp.id);
    let frsize = normalize_frsize(inp.block_size, inp.fragment_size);
    let words: [(usize, u64); 9] = [
        (STATFS_OFF_TYPE, inp.magic),
        (STATFS_OFF_BSIZE, inp.block_size),
        (STATFS_OFF_BLOCKS, inp.blocks),
        (24, inp.blocks_free),
        (32, inp.blocks_available),
        (40, inp.files),
        (48, inp.files_free),
        (STATFS_OFF_NAMELEN, inp.name_length),
        (72, frsize),
    ];
    let mut i = 0;
    while i < words.len() {
        let (off, v) = words[i];
        let b = v.to_le_bytes();
        let mut j = 0;
        while j < 8 {
            out[off + j] = b[j];
            j += 1;
        }
        i += 1;
    }
    let f0 = (fsid[0] as u32).to_le_bytes();
    let f1 = (fsid[1] as u32).to_le_bytes();
    let fl = inp.flags.to_le_bytes();
    let mut j = 0;
    while j < 4 {
        out[STATFS_OFF_FSID + j] = f0[j];
        out[STATFS_OFF_FSID + 4 + j] = f1[j];
        j += 1;
    }
    let mut j = 0;
    while j < 8 {
        out[STATFS_OFF_FLAGS + j] = fl[j];
        j += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_offsets_are_strictly_ordered() {
        const {
            assert!(STATFS_OFF_TYPE < STATFS_OFF_BSIZE);
            assert!(STATFS_OFF_BSIZE < STATFS_OFF_BLOCKS);
            assert!(STATFS_OFF_BLOCKS < STATFS_OFF_FSID);
            assert!(STATFS_OFF_FSID < STATFS_OFF_NAMELEN);
            assert!(STATFS_OFF_NAMELEN < STATFS_OFF_FLAGS);
            assert!(STATFS_OFF_FLAGS < STATFS_OFF_SPARE);
            assert!(STATFS_OFF_SPARE < STATFS_SIZE_BYTES);
            assert!(STATFS_SIZE_BYTES.is_multiple_of(STATFS_ALIGN_BYTES));
        }
    }

    #[test]
    fn normalize_frsize_falls_back_to_block_size() {
        assert_eq!(normalize_frsize(4096, 0), 4096);
        assert_eq!(normalize_frsize(4096, 512), 512);
    }

    #[test]
    fn fsid_round_trip_preserves_all_bits() {
        for id in [0u64, 1, 0x89ab_cdef_0123_4567, u64::MAX] {
            let words = split_fsid_i32(id);
            assert_eq!(join_fsid_i32(words), id);
        }
    }

    #[test]
    fn encodes_statfs_fields_and_clears_spare_words() {
        let inp = StatFsInput {
            magic: 0x5049_4446,
            block_size: 4096,
            blocks: 1,
            blocks_free: 2,
            blocks_available: 3,
            files: 4,
            files_free: 5,
            id: 0x89ab_cdef_0123_4567,
            name_length: 255,
            fragment_size: 512,
            flags: 0x20,
        };
        let b = encode_statfs(inp);
        let r8 = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
        let r4 = |off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) as i32;
        assert_eq!(r8(STATFS_OFF_TYPE), 0x5049_4446);
        assert_eq!(r8(STATFS_OFF_BSIZE), 4096);
        assert_eq!((r8(16), r8(24), r8(32)), (1, 2, 3));
        assert_eq!((r8(40), r8(48)), (4, 5));
        assert_eq!(
            [r4(STATFS_OFF_FSID), r4(STATFS_OFF_FSID + 4)],
            [0x0123_4567, 0x89ab_cdefu32 as i32]
        );
        assert_eq!(r8(STATFS_OFF_NAMELEN), 255);
        assert_eq!(r8(72), 512);
        assert_eq!(r8(STATFS_OFF_FLAGS), 0x20);
        assert_eq!(&b[STATFS_OFF_SPARE..STATFS_SIZE_BYTES], &[0u8; 32]);
        let fb = encode_statfs(StatFsInput {
            fragment_size: 0,
            ..inp
        });
        assert_eq!(u64::from_le_bytes(fb[72..80].try_into().unwrap()), 4096);
    }

    #[test]
    fn fsid_word_order_matches_linux_abi() {
        let words = split_fsid_i32(0x89ab_cdef_0123_4567);
        assert_eq!(words, [0x0123_4567, 0x89ab_cdefu32 as i32]);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_statfs_fsid_and_frsize_sound() {
        let id: u64 = kani::any();
        assert_eq!(join_fsid_i32(split_fsid_i32(id)), id);
        let bsize: u64 = kani::any();
        let frsize: u64 = kani::any();
        let eff = normalize_frsize(bsize, frsize);
        if frsize == 0 {
            assert_eq!(eff, bsize);
        } else {
            assert_eq!(eff, frsize);
        }
    }
}
