//! Pure-safe Linux `statx(2)` and `statfs(2)` bitmasks, attributes, `fsid`
//! splitting, fragment-size fallback, and timestamp conversion.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::bitflags;
use core::time::Duration;

bitflags! {
    /// Request and reply bitmask for `statx(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct StatXMask: u32 {
        /// File type bits in `stx_mode`.
        const STATX_TYPE = 0x0001;
        /// Permission bits in `stx_mode`.
        const STATX_MODE = 0x0002;
        /// Link count (`stx_nlink`).
        const STATX_NLINK = 0x0004;
        /// Owner user ID (`stx_uid`).
        const STATX_UID = 0x0008;
        /// Owner group ID (`stx_gid`).
        const STATX_GID = 0x0010;
        /// Last access time (`stx_atime`).
        const STATX_ATIME = 0x0020;
        /// Last modification time (`stx_mtime`).
        const STATX_MTIME = 0x0040;
        /// Last status change time (`stx_ctime`).
        const STATX_CTIME = 0x0080;
        /// Inode number (`stx_ino`).
        const STATX_INO = 0x0100;
        /// Logical file size (`stx_size`).
        const STATX_SIZE = 0x0200;
        /// Allocated 512-byte blocks (`stx_blocks`).
        const STATX_BLOCKS = 0x0400;
        /// All basic POSIX stat fields.
        const STATX_BASIC_STATS = 0x07ff;
        /// Creation/birth time (`stx_btime`).
        const STATX_BTIME = 0x0800;
        /// Basic stats plus birth time.
        const STATX_ALL = 0x0fff;
        /// Mount ID (`stx_mnt_id`).
        const STATX_MNT_ID = 0x1000;
        /// Direct I/O alignment fields.
        const STATX_DIOALIGN = 0x2000;
        /// Unique 64-bit mount ID.
        const STATX_MNT_ID_UNIQUE = 0x4000;
        /// Subvolume ID (`stx_subvol`).
        const STATX_SUBVOL = 0x8000;
        /// Atomic write capabilities.
        const STATX_WRITE_ATOMIC = 0x10000;
    }

    /// Attribute flags reported by `statx(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct StatXAttr: u64 {
        /// File is compressed.
        const STATX_ATTR_COMPRESSED = 0x0004;
        /// File is immutable.
        const STATX_ATTR_IMMUTABLE = 0x0010;
        /// File is append-only.
        const STATX_ATTR_APPEND = 0x0020;
        /// File is excluded from backup dumps.
        const STATX_ATTR_NODUMP = 0x0040;
        /// File is encrypted.
        const STATX_ATTR_ENCRYPTED = 0x0800;
        /// Directory is an automount point.
        const STATX_ATTR_AUTOMOUNT = 0x1000;
        /// Entry is the root of a mount.
        const STATX_ATTR_MOUNT_ROOT = 0x2000;
        /// File is protected by fs-verity.
        const STATX_ATTR_VERITY = 0x100000;
        /// File uses DAX direct access.
        const STATX_ATTR_DAX = 0x200000;
        /// File bypasses security checks.
        const STATX_ATTR_NOSECURITY = 0x00400000;
    }
}

/// Splits a 64-bit filesystem ID into Linux `fsid_t` `[low, high]` words.
#[must_use]
pub const fn fsid_words(value: u64) -> [i32; 2] {
    [value as u32 as i32, (value >> 32) as u32 as i32]
}

/// Returns `fragment_size`, falling back to `block_size` when zero (branchless).
#[must_use]
pub const fn effective_frsize(block_size: u64, fragment_size: u64) -> u64 {
    let is_zero = (fragment_size == 0) as u64;
    let sel = 0u64.wrapping_sub(is_zero);
    (block_size & sel) | (fragment_size & !sel)
}

/// Converts a [`Duration`] into `(tv_sec, tv_nsec)` matching `struct statx_timestamp`.
#[must_use]
pub const fn duration_to_statx_ts(duration: Duration) -> (i64, u32) {
    (duration.as_secs() as i64, duration.subsec_nanos())
}

/// Combines `stx_mode` file-type and permission bits according to `mask` (branchless).
#[must_use]
pub const fn statx_mode_for_mask(
    mask: StatXMask,
    file_type_bits: u32,
    perm_bits: u32,
) -> (u32, u16) {
    let bits = mask.bits();
    let has_type = (bits & StatXMask::STATX_TYPE.bits()) != 0;
    let has_mode = (bits & StatXMask::STATX_MODE.bits()) != 0;
    let type_sel = 0u16.wrapping_sub(has_type as u16);
    let mode_sel = 0u16.wrapping_sub(has_mode as u16);
    let out_mask = bits & (StatXMask::STATX_TYPE.bits() | StatXMask::STATX_MODE.bits());
    let out_mode = ((file_type_bits as u16) & type_sel) | ((perm_bits as u16) & mode_sel);
    (out_mask, out_mode)
}

/// Size in bytes of the serialized Linux `struct statx` payload prefix written by [`build_statx`].
pub const STATX_BYTES_LEN: usize = 240;

/// Linux `struct statx_timestamp` (`tv_sec`, `tv_nsec`, padding).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatXTimestamp {
    /// Seconds since the Unix epoch.
    pub tv_sec: i64,
    /// Nanoseconds within the second.
    pub tv_nsec: u32,
    /// Explicit ABI padding.
    pub pad1: i32,
}

impl From<Duration> for StatXTimestamp {
    fn from(duration: Duration) -> Self {
        let (tv_sec, tv_nsec) = duration_to_statx_ts(duration);
        Self {
            tv_sec,
            tv_nsec,
            pad1: 0,
        }
    }
}

/// Linux `uapi/linux/stat.h` `struct statx` with exact ABI field offsets
/// (`stx_rdev_*`/`stx_dev_*` at `0x80..0x8f`, `stx_mnt_id` at `0x90`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatX {
    /// Mask of filled fields.
    pub stx_mask: u32,
    /// Preferred block size for filesystem I/O.
    pub stx_blksize: u32,
    /// Extra file attribute indicators.
    pub stx_attributes: u64,
    /// Number of hard links.
    pub stx_nlink: u32,
    /// User ID of owner.
    pub stx_uid: u32,
    /// Group ID of owner.
    pub stx_gid: u32,
    /// File type and mode.
    pub stx_mode: u16,
    /// Explicit ABI padding.
    pub pad1: u16,
    /// Inode number.
    pub stx_ino: u64,
    /// Total size in bytes.
    pub stx_size: u64,
    /// Number of 512-byte blocks allocated.
    pub stx_blocks: u64,
    /// Mask of attributes supported by the filesystem.
    pub stx_attributes_mask: u64,
    /// Last access timestamp.
    pub stx_atime: StatXTimestamp,
    /// Creation timestamp.
    pub stx_btime: StatXTimestamp,
    /// Last status change timestamp.
    pub stx_ctime: StatXTimestamp,
    /// Last modification timestamp.
    pub stx_mtime: StatXTimestamp,
    /// Device major ID (offset `0x80`).
    pub stx_rdev_major: u32,
    /// Device minor ID (offset `0x84`).
    pub stx_rdev_minor: u32,
    /// Filesystem major ID (offset `0x88`).
    pub stx_dev_major: u32,
    /// Filesystem minor ID (offset `0x8c`).
    pub stx_dev_minor: u32,
    /// Mount ID (offset `0x90`).
    pub stx_mnt_id: u64,
    /// Memory alignment for direct I/O.
    pub stx_dio_mem_align: u32,
    /// Offset alignment for direct I/O.
    pub stx_dio_offset_align: u32,
    /// Subvolume ID.
    pub stx_subvol: u64,
    /// Minimum atomic write unit size.
    pub stx_atomic_write_unit_min: u32,
    /// Maximum atomic write unit size.
    pub stx_atomic_write_unit_max: u32,
    /// Maximum segments for atomic writes.
    pub stx_atomic_write_segments_max: u32,
    /// Offset alignment for direct I/O reads.
    pub stx_dio_read_offset_align: u32,
    /// Optimized maximum atomic write unit size.
    pub stx_atomic_write_unit_max_opt: u32,
    /// Explicit padding before 8-byte aligned trailing fields.
    pub pad2: u32,
    /// Reserved ABI padding words.
    pub unused: [u64; 6],
}

/// Inputs used by [`build_statx`] to populate a [`StatX`] structure.
#[derive(Clone, Copy, Debug)]
pub struct StatXInput {
    /// Requested `statx(2)` mask.
    pub mask: StatXMask,
    /// File type mode bits.
    pub file_type_bits: u32,
    /// Permission mode bits.
    pub perm_bits: u32,
    /// Hard link count.
    pub nlink: u32,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Inode number.
    pub ino: u64,
    /// Filesystem ID (reported in `stx_dev_minor`).
    pub fs_id: u64,
    /// Logical byte size.
    pub size: u64,
    /// Allocated 512-byte blocks.
    pub blocks: u64,
    /// Last access time.
    pub atime: Duration,
    /// Last modification time.
    pub mtime: Duration,
    /// Last status change time.
    pub ctime: Duration,
    /// Creation time.
    pub btime: Duration,
    /// Resolved mount identifier.
    pub mnt_id: u64,
    /// Whether the target inode is the root of `mnt_id`.
    pub is_mnt_root: bool,
}

/// Builds a [`StatX`] response matching Linux ABI offsets and requested mask bits.
#[must_use]
pub fn build_statx(inp: StatXInput) -> StatX {
    let mut s = StatX::default();
    let (mm, mv) = statx_mode_for_mask(inp.mask, inp.file_type_bits, inp.perm_bits);
    s.stx_mask |= mm;
    s.stx_mode = mv;
    macro_rules! field {
        ($bit:ident, $dst:ident, $val:expr) => {
            if inp.mask.contains(StatXMask::$bit) {
                s.stx_mask |= StatXMask::$bit.bits();
                s.$dst = $val;
            }
        };
    }
    field!(STATX_NLINK, stx_nlink, inp.nlink);
    field!(STATX_UID, stx_uid, inp.uid);
    field!(STATX_GID, stx_gid, inp.gid);
    field!(STATX_ATIME, stx_atime, inp.atime.into());
    field!(STATX_MTIME, stx_mtime, inp.mtime.into());
    field!(STATX_CTIME, stx_ctime, inp.ctime.into());
    field!(STATX_INO, stx_ino, inp.ino);
    field!(STATX_SIZE, stx_size, inp.size);
    field!(STATX_BLOCKS, stx_blocks, inp.blocks);
    field!(STATX_BTIME, stx_btime, inp.btime.into());
    if inp.mask.contains(StatXMask::STATX_MNT_ID_UNIQUE) {
        s.stx_mask |= StatXMask::STATX_MNT_ID_UNIQUE.bits();
        s.stx_mnt_id = inp.mnt_id;
    } else if inp.mask.contains(StatXMask::STATX_MNT_ID) {
        s.stx_mask |= StatXMask::STATX_MNT_ID.bits();
        s.stx_mnt_id = inp.mnt_id;
    }
    s.stx_dev_minor = inp.fs_id as u32;
    s.stx_attributes_mask = StatXAttr::STATX_ATTR_MOUNT_ROOT.bits();
    if inp.is_mnt_root {
        s.stx_attributes |= StatXAttr::STATX_ATTR_MOUNT_ROOT.bits();
    }
    s
}

impl StatX {
    /// Serializes this [`StatX`] into little-endian Linux ABI wire bytes.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; STATX_BYTES_LEN] {
        fn put4(out: &mut [u8], off: usize, v: u32) {
            out[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn put8(out: &mut [u8], off: usize, v: u64) {
            out[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        let mut out = [0u8; STATX_BYTES_LEN];
        put4(&mut out, 0x00, self.stx_mask);
        put4(&mut out, 0x04, self.stx_blksize);
        put8(&mut out, 0x08, self.stx_attributes);
        put4(&mut out, 0x10, self.stx_nlink);
        put4(&mut out, 0x14, self.stx_uid);
        put4(&mut out, 0x18, self.stx_gid);
        out[0x1c..0x1e].copy_from_slice(&self.stx_mode.to_le_bytes());
        out[0x1e..0x20].copy_from_slice(&self.pad1.to_le_bytes());
        put8(&mut out, 0x20, self.stx_ino);
        put8(&mut out, 0x28, self.stx_size);
        put8(&mut out, 0x30, self.stx_blocks);
        put8(&mut out, 0x38, self.stx_attributes_mask);
        for (off, ts) in [
            (0x40, self.stx_atime),
            (0x50, self.stx_btime),
            (0x60, self.stx_ctime),
            (0x70, self.stx_mtime),
        ] {
            put8(&mut out, off, ts.tv_sec as u64);
            put4(&mut out, off + 8, ts.tv_nsec);
            put4(&mut out, off + 12, ts.pad1 as u32);
        }
        put4(&mut out, 0x80, self.stx_rdev_major);
        put4(&mut out, 0x84, self.stx_rdev_minor);
        put4(&mut out, 0x88, self.stx_dev_major);
        put4(&mut out, 0x8c, self.stx_dev_minor);
        put8(&mut out, 0x90, self.stx_mnt_id);
        put4(&mut out, 0x98, self.stx_dio_mem_align);
        put4(&mut out, 0x9c, self.stx_dio_offset_align);
        put8(&mut out, 0xa0, self.stx_subvol);
        put4(&mut out, 0xa8, self.stx_atomic_write_unit_min);
        put4(&mut out, 0xac, self.stx_atomic_write_unit_max);
        put4(&mut out, 0xb0, self.stx_atomic_write_segments_max);
        put4(&mut out, 0xb4, self.stx_dio_read_offset_align);
        put4(&mut out, 0xb8, self.stx_atomic_write_unit_max_opt);
        put4(&mut out, 0xbc, self.pad2);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsid_and_frsize_helpers() {
        assert_eq!(
            fsid_words(0x89ab_cdef_0123_4567),
            [0x0123_4567, 0x89ab_cdefu32 as i32]
        );
        assert_eq!(effective_frsize(4096, 0), 4096);
        assert_eq!(effective_frsize(4096, 512), 512);
        assert_eq!(duration_to_statx_ts(Duration::new(12, 345)), (12, 345));
    }

    #[test]
    fn statx_mode_mask_selection() {
        let (m, mode) = statx_mode_for_mask(StatXMask::STATX_TYPE, 0o100000, 0o644);
        assert_eq!(m, StatXMask::STATX_TYPE.bits());
        assert_eq!(mode, 0o100000u32 as u16);

        let (m, mode) = statx_mode_for_mask(
            StatXMask::STATX_TYPE | StatXMask::STATX_MODE,
            0o100000,
            0o644,
        );
        assert_eq!(m, (StatXMask::STATX_TYPE | StatXMask::STATX_MODE).bits());
        assert_eq!(mode, (0o100000u32 | 0o644) as u16);
    }

    #[test]
    fn statx_linux_abi_offsets_and_mnt_id_unique() {
        assert_eq!(core::mem::size_of::<StatX>(), STATX_BYTES_LEN);
        assert_eq!(core::mem::offset_of!(StatX, stx_rdev_major), 0x80);
        assert_eq!(core::mem::offset_of!(StatX, stx_rdev_minor), 0x84);
        assert_eq!(core::mem::offset_of!(StatX, stx_dev_major), 0x88);
        assert_eq!(core::mem::offset_of!(StatX, stx_dev_minor), 0x8c);
        assert_eq!(core::mem::offset_of!(StatX, stx_mnt_id), 0x90);
        let stx = build_statx(StatXInput {
            mask: StatXMask::STATX_BASIC_STATS | StatXMask::STATX_MNT_ID_UNIQUE,
            file_type_bits: 0o040000,
            perm_bits: 0o755,
            nlink: 2,
            uid: 0,
            gid: 0,
            ino: 42,
            fs_id: 7,
            size: 4096,
            blocks: 8,
            atime: Duration::new(1, 2),
            mtime: Duration::new(3, 4),
            ctime: Duration::new(5, 6),
            btime: Duration::new(7, 8),
            mnt_id: 0x1234_5678_9abc_def0,
            is_mnt_root: true,
        });
        assert_eq!(stx.stx_mnt_id, 0x1234_5678_9abc_def0);
        assert_eq!(stx.stx_dev_minor, 7);
        assert_ne!(stx.stx_mask & StatXMask::STATX_MNT_ID_UNIQUE.bits(), 0);
        assert_ne!(
            stx.stx_attributes & StatXAttr::STATX_ATTR_MOUNT_ROOT.bits(),
            0
        );
        let wire = stx.to_le_bytes();
        assert_eq!(
            u64::from_le_bytes(wire[0x90..0x98].try_into().unwrap()),
            0x1234_5678_9abc_def0
        );
        assert_eq!(u32::from_le_bytes(wire[0x8c..0x90].try_into().unwrap()), 7);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fsid_round_trip() {
        let id: u64 = kani::any();
        let [lo, hi] = fsid_words(id);
        let rebuilt = (lo as u32 as u64) | ((hi as u32 as u64) << 32);
        assert_eq!(rebuilt, id);
    }

    #[kani::proof]
    fn kani_effective_frsize_non_zero_when_block_non_zero() {
        let bs: u64 = kani::any();
        let fs: u64 = kani::any();
        let eff = effective_frsize(bs, fs);
        if fs == 0 {
            assert_eq!(eff, bs);
        } else {
            assert_eq!(eff, fs);
        }
    }

    #[kani::proof]
    fn kani_statx_mode_for_mask_equiv_reference() {
        let raw_mask: u32 = kani::any();
        let mask = StatXMask::from_bits_truncate(raw_mask);
        let ftype: u32 = kani::any();
        let perm: u32 = kani::any();
        let mut ref_mask = 0u32;
        let mut ref_mode = 0u16;
        if mask.contains(StatXMask::STATX_TYPE) {
            ref_mask |= StatXMask::STATX_TYPE.bits();
            ref_mode = ftype as u16;
        }
        if mask.contains(StatXMask::STATX_MODE) {
            ref_mask |= StatXMask::STATX_MODE.bits();
            ref_mode |= perm as u16;
        }
        assert_eq!(statx_mode_for_mask(mask, ftype, perm), (ref_mask, ref_mode));
    }
}
