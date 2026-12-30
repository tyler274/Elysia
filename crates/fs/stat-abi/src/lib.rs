//! Pure-safe POSIX `stat(2)` / `newfstatat(2)` mode composition and timestamp
//! conversion helpers.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::time::Duration;

/// Expected `sizeof(struct stat)` on Linux `x86_64`.
pub const STAT_SIZE_X86_64: usize = 144;
/// Expected `offsetof(struct stat, st_nlink)` on Linux `x86_64`.
pub const STAT_OFF_NLINK_X86_64: usize = 16;
/// Expected `offsetof(struct stat, st_mode)` on Linux `x86_64`.
pub const STAT_OFF_MODE_X86_64: usize = 24;
/// Expected `offsetof(struct stat, st_rdev)` on Linux `x86_64`.
pub const STAT_OFF_RDEV_X86_64: usize = 40;
/// Expected `offsetof(struct stat, st_size)` on Linux `x86_64`.
pub const STAT_OFF_SIZE_X86_64: usize = 48;
/// Expected `offsetof(struct stat, st_atime)` on Linux `x86_64`.
pub const STAT_OFF_ATIME_X86_64: usize = 72;

/// Expected `offsetof(struct stat, st_rdev)` on generic Linux targets (such as `aarch64`).
pub const STAT_OFF_RDEV_GENERIC: usize = 32;

/// Encodes a Linux device `(major, minor)` pair into `st_rdev` (`dev_t`).
#[must_use]
pub const fn encode_rdev(major: u64, minor: u64) -> u64 {
    ((major & 0x0000_0fff) << 8)
        | ((major & 0xffff_f000) << 32)
        | (minor & 0x0000_00ff)
        | ((minor & 0xffff_ff00) << 12)
}

/// Combines POSIX permission bits and file-type bits into `st_mode`.
#[must_use]
pub const fn combine_stat_mode(perm_bits: u16, file_type_bits: u32) -> u32 {
    (perm_bits as u32) | file_type_bits
}

/// Converts a [`Duration`] into `(tv_sec, tv_nsec)` suitable for `struct stat`.
#[must_use]
pub const fn duration_to_stat_ts(duration: Duration) -> (i64, u64) {
    (duration.as_secs() as i64, duration.subsec_nanos() as u64)
}

/// Expected `sizeof(struct stat)` on generic Linux targets (such as `aarch64`).
pub const STAT_SIZE_GENERIC: usize = 128;

/// Platform-independent attributes encoded into Linux `struct stat` wire bytes.
#[derive(Clone, Copy, Debug)]
pub struct StatInput {
    /// Filesystem ID (`st_dev`).
    pub fs_id: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// POSIX permission bits.
    pub perm_bits: u16,
    /// File type bits.
    pub file_type_bits: u32,
    /// Hard link count (`st_nlink`).
    pub nlink: u32,
    /// Owner UID (`st_uid`).
    pub uid: u32,
    /// Owner GID (`st_gid`).
    pub gid: u32,
    /// Device ID for special files (`st_rdev`).
    pub rdev: u64,
    /// Logical byte size (`st_size`).
    pub size: u64,
    /// Preferred block size (`st_blksize`).
    pub block_size: u64,
    /// Last access timestamp.
    pub atime: Duration,
    /// Last modification timestamp.
    pub mtime: Duration,
    /// Last status change timestamp.
    pub ctime: Duration,
}

fn put4(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put8(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Encodes [`StatInput`] into the 144-byte Linux `x86_64` `struct stat` layout.
#[must_use]
pub fn encode_stat_x86_64(inp: StatInput) -> [u8; STAT_SIZE_X86_64] {
    let mut out = [0u8; STAT_SIZE_X86_64];
    let mode = combine_stat_mode(inp.perm_bits, inp.file_type_bits);
    let (at_s, at_ns) = duration_to_stat_ts(inp.atime);
    let (mt_s, mt_ns) = duration_to_stat_ts(inp.mtime);
    let (ct_s, ct_ns) = duration_to_stat_ts(inp.ctime);
    put8(&mut out, 0x00, inp.fs_id);
    put8(&mut out, 0x08, inp.ino);
    put8(&mut out, 0x10, u64::from(inp.nlink));
    put4(&mut out, 0x18, mode);
    put4(&mut out, 0x1c, inp.uid);
    put4(&mut out, 0x20, inp.gid);
    put8(&mut out, STAT_OFF_RDEV_X86_64, inp.rdev);
    put8(&mut out, 0x30, inp.size);
    put8(&mut out, 0x38, inp.block_size);
    put8(&mut out, 0x48, at_s as u64);
    put8(&mut out, 0x50, at_ns);
    put8(&mut out, 0x58, mt_s as u64);
    put8(&mut out, 0x60, mt_ns);
    put8(&mut out, 0x68, ct_s as u64);
    put8(&mut out, 0x70, ct_ns);
    out
}

/// Encodes [`StatInput`] into the 128-byte generic (`aarch64`) Linux `struct stat` layout.
#[must_use]
pub fn encode_stat_generic(inp: StatInput) -> [u8; STAT_SIZE_GENERIC] {
    let mut out = [0u8; STAT_SIZE_GENERIC];
    let mode = combine_stat_mode(inp.perm_bits, inp.file_type_bits);
    let (at_s, at_ns) = duration_to_stat_ts(inp.atime);
    let (mt_s, mt_ns) = duration_to_stat_ts(inp.mtime);
    let (ct_s, ct_ns) = duration_to_stat_ts(inp.ctime);
    put8(&mut out, 0x00, inp.fs_id);
    put8(&mut out, 0x08, inp.ino);
    put4(&mut out, 0x10, mode);
    put4(&mut out, 0x14, inp.nlink);
    put4(&mut out, 0x18, inp.uid);
    put4(&mut out, 0x1c, inp.gid);
    put8(&mut out, STAT_OFF_RDEV_GENERIC, inp.rdev);
    put8(&mut out, 0x30, inp.size);
    put4(&mut out, 0x38, inp.block_size as u32);
    put8(&mut out, 0x48, at_s as u64);
    put8(&mut out, 0x50, at_ns);
    put8(&mut out, 0x58, mt_s as u64);
    put8(&mut out, 0x60, mt_ns);
    put8(&mut out, 0x68, ct_s as u64);
    put8(&mut out, 0x70, ct_ns);
    out
}

/// Encodes [`StatInput`] for the current target architecture.
#[must_use]
#[cfg(target_arch = "x86_64")]
pub fn encode_stat(inp: StatInput) -> [u8; STAT_SIZE_X86_64] {
    encode_stat_x86_64(inp)
}

/// Encodes [`StatInput`] for the current target architecture.
#[must_use]
#[cfg(not(target_arch = "x86_64"))]
pub fn encode_stat(inp: StatInput) -> [u8; STAT_SIZE_GENERIC] {
    encode_stat_generic(inp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combines_file_type_and_permissions() {
        assert_eq!(combine_stat_mode(0o644, 0o100_000), 0o100_644);
        assert_eq!(combine_stat_mode(0o755, 0o040_000), 0o040_755);
    }

    #[test]
    fn converts_duration_to_timespec_pair() {
        assert_eq!(duration_to_stat_ts(Duration::ZERO), (0, 0));
        assert_eq!(
            duration_to_stat_ts(Duration::new(123, 999_999_999)),
            (123, 999_999_999)
        );
    }

    #[test]
    fn x86_64_layout_constants_ordered() {
        const {
            assert!(STAT_OFF_NLINK_X86_64 < STAT_OFF_MODE_X86_64);
            assert!(STAT_OFF_MODE_X86_64 < STAT_OFF_RDEV_X86_64);
            assert!(STAT_OFF_RDEV_X86_64 < STAT_OFF_SIZE_X86_64);
            assert!(STAT_OFF_SIZE_X86_64 < STAT_OFF_ATIME_X86_64);
            assert!(STAT_OFF_ATIME_X86_64 < STAT_SIZE_X86_64);
            assert!(STAT_OFF_RDEV_GENERIC == 0x20);
        }
    }

    #[test]
    fn mode_preserves_low_bits() {
        let mode = combine_stat_mode(0o4750, 0o100_000);
        assert_eq!(mode & 0o7777, 0o4750);
    }

    #[test]
    fn encodes_rdev_matching_linux_dev_t() {
        assert_eq!(encode_rdev(0, 0), 0);
        assert_eq!(encode_rdev(5, 1), 0x501);
        assert_eq!(encode_rdev(1, 3), 0x103);
        assert_eq!(encode_rdev(136, 0), 0x8800);
        assert_eq!(encode_rdev(0x1_2345, 0x67_89ab), 0x0001_2006_7893_45ab);
    }

    #[test]
    fn encodes_stat_layouts_at_expected_offsets() {
        let rdev = encode_rdev(5, 1);
        let inp = StatInput {
            fs_id: 9,
            ino: 77,
            perm_bits: 0o644,
            file_type_bits: 0o020_000,
            nlink: 3,
            uid: 1000,
            gid: 100,
            rdev,
            size: 1234,
            block_size: 4096,
            atime: Duration::new(10, 11),
            mtime: Duration::new(20, 22),
            ctime: Duration::new(30, 33),
        };
        let x = encode_stat_x86_64(inp);
        assert_eq!(u64::from_le_bytes(x[0x10..0x18].try_into().unwrap()), 3);
        assert_eq!(
            u32::from_le_bytes(x[0x18..0x1c].try_into().unwrap()),
            0o020_644
        );
        assert_eq!(u64::from_le_bytes(x[0x28..0x30].try_into().unwrap()), rdev);
        assert_eq!(u64::from_le_bytes(x[0x30..0x38].try_into().unwrap()), 1234);
        assert_eq!(u64::from_le_bytes(x[0x48..0x50].try_into().unwrap()), 10);
        let g = encode_stat_generic(inp);
        assert_eq!(
            u32::from_le_bytes(g[0x10..0x14].try_into().unwrap()),
            0o020_644
        );
        assert_eq!(u32::from_le_bytes(g[0x14..0x18].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(g[0x20..0x28].try_into().unwrap()), rdev);
        assert_eq!(u64::from_le_bytes(g[0x30..0x38].try_into().unwrap()), 1234);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_combine_stat_mode_preserves_perms() {
        let perms: u16 = kani::any();
        let ftype: u32 = kani::any();
        let mode = combine_stat_mode(perms, ftype);
        assert_eq!(mode & (perms as u32), perms as u32);
        assert_eq!(mode & ftype, ftype);
    }

    #[kani::proof]
    fn kani_encode_rdev_low_fields() {
        let major: u32 = kani::any();
        let minor: u32 = kani::any();
        let dev = encode_rdev(u64::from(major), u64::from(minor));
        assert_eq!(dev & 0xff, u64::from(minor & 0xff));
        assert_eq!((dev >> 8) & 0xfff, u64::from(major & 0xfff));
    }
}
