//! Pure-safe `/proc/<pid>/*` file-kind parsing, text formatting, and user
//! namespace `uid_map`/`gid_map`/`setgroups` validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod sys_info;
pub mod sysctl;
pub mod task_fmt;

pub use sysctl::NumericSysctl;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::str::FromStr;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Static `/proc/<pid>/` entries paired with dirent kind (`0` = file, `1` = dir, `2` = symlink).
pub const PROC_TASK_DIR_ENTRIES: &[(&str, u8)] = &[
    ("status", 0),
    ("comm", 0),
    ("cmdline", 0),
    ("state", 0),
    ("cwd", 2),
    ("stat", 0),
    ("fd", 1),
    ("fdinfo", 1),
    ("maps", 0),
    ("exe", 0),
    ("cgroup", 0),
    ("setgroups", 0),
    ("uid_map", 0),
    ("gid_map", 0),
    ("oom_score_adj", 0),
    ("mountinfo", 0),
    ("ns", 1),
];

/// Linux `PROC_MNT_INIT_INO` assigned to the initial mount namespace.
pub const INIT_MNT_NS_INO: u64 = 0xF000_0001;
/// Linux `PROC_NET_INIT_INO` assigned to the initial network namespace.
pub const INIT_NET_NS_INO: u64 = 0xF000_0000;
/// Linux `PROC_IPC_INIT_INO` assigned to the initial IPC namespace.
pub const INIT_IPC_NS_INO: u64 = 0xEFFF_FFFF;
/// Linux `PROC_UTS_INIT_INO` assigned to the initial UTS namespace.
pub const INIT_UTS_NS_INO: u64 = 0xEFFF_FFFE;
/// Linux `PROC_USER_INIT_INO` assigned to the initial user namespace.
pub const INIT_USER_NS_INO: u64 = 0xEFFF_FFFD;
/// Linux `PROC_PID_INIT_INO` assigned to the initial PID namespace.
pub const INIT_PID_NS_INO: u64 = 0xEFFF_FFFC;
/// Linux `PROC_CGROUP_INIT_INO` assigned to the initial cgroup namespace.
pub const INIT_CGROUP_NS_INO: u64 = 0xEFFF_FFFB;

/// Static directory entries exposed under `/proc/<pid>/ns/` (`kind`: `2` = symlink).
pub const PROC_NS_DIR_ENTRIES: &[(&str, u8)] = &[
    ("cgroup", 2),
    ("ipc", 2),
    ("mnt", 2),
    ("net", 2),
    ("pid", 2),
    ("user", 2),
    ("uts", 2),
];

/// Static entries for `/proc/<pid>/` (`kind == 0`, includes `"task"`), `/proc/<pid>/task/<tid>/`
/// (`kind == 1`), and `/proc/<pid>/ns/` (`kind == 2`).
#[must_use]
pub fn task_dir_entries(kind: u8) -> alloc::vec::Vec<(&'static str, u8)> {
    match kind {
        2 => PROC_NS_DIR_ENTRIES.to_vec(),
        1 => PROC_TASK_DIR_ENTRIES.to_vec(),
        _ => {
            let mut out = PROC_TASK_DIR_ENTRIES.to_vec();
            out.push(("task", 1));
            out
        }
    }
}

/// Maps a `/proc/<pid>/ns/<name>` segment to its [`TaskFileType`].
#[must_use]
pub fn parse_ns_entry(name: &str) -> Option<TaskFileType> {
    match name {
        "cgroup" => Some(TaskFileType::NsCgroup),
        "ipc" => Some(TaskFileType::NsIpc),
        "mnt" => Some(TaskFileType::NsMnt),
        "net" => Some(TaskFileType::NsNet),
        "pid" => Some(TaskFileType::NsPid),
        "user" => Some(TaskFileType::NsUser),
        "uts" => Some(TaskFileType::NsUts),
        _ => None,
    }
}

/// Formats a `/proc/<pid>/ns/<kind>` magic-link target (`"<kind>:[<ino>]"`).
#[must_use]
pub fn format_ns_link(kind: &str, ino: u64) -> String {
    alloc::format!("{kind}:[{ino}]")
}

/// Deterministically derives a non-pointer namespace inode in `0xF000_0002..=0xFFFF_FFFF`
/// from `(domain_seed, token)` so private namespaces never collide with init inodes.
#[must_use]
pub const fn derived_ns_ino(domain_seed: u64, token: u64) -> u64 {
    let mut x = token ^ domain_seed.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    INIT_MNT_NS_INO + 1 + (x % 0x0FFF_FFFE)
}

/// Deterministically derives a non-pointer namespace inode in `0xF000_0002..=0xFFFF_FFFF`
/// for a private mount namespace identity token.
#[must_use]
pub const fn derived_mnt_ns_ino(token: u64) -> u64 {
    let mut x = token ^ 0x9E37_79B9_7F4A_7C15;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    INIT_MNT_NS_INO + 1 + (x % 0x0FFF_FFFE)
}

/// Supported `/proc/<pid>/<name>` entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskFileType {
    /// `/proc/<pid>/status`.
    Status,
    /// `/proc/<pid>/comm`.
    Comm,
    /// `/proc/<pid>/cmdline`.
    Cmdline,
    /// `/proc/<pid>/cwd`.
    Cwd,
    /// `/proc/<pid>/root`.
    Root,
    /// `/proc/<pid>/state`.
    State,
    /// `/proc/<pid>/stat`.
    Stat,
    /// `/proc/<pid>/maps`.
    Maps,
    /// `/proc/<pid>/exe`.
    Exe,
    /// `/proc/<pid>/cgroup`.
    Cgroup,
    /// `/proc/<pid>/setgroups`.
    Setgroups,
    /// `/proc/<pid>/uid_map`.
    UidMap,
    /// `/proc/<pid>/gid_map`.
    GidMap,
    /// `/proc/<pid>/oom_score_adj`.
    OomScoreAdj,
    /// `/proc/<pid>/mountinfo`.
    Mountinfo,
    /// `/proc/<pid>/ns/mnt` magic symlink.
    NsMnt,
    /// `/proc/<pid>/ns/user` magic symlink.
    NsUser,
    /// `/proc/<pid>/ns/uts` magic symlink.
    NsUts,
    /// `/proc/<pid>/ns/ipc` magic symlink.
    NsIpc,
    /// `/proc/<pid>/ns/pid` magic symlink.
    NsPid,
    /// `/proc/<pid>/ns/net` magic symlink.
    NsNet,
    /// `/proc/<pid>/ns/cgroup` magic symlink.
    NsCgroup,
}

impl TaskFileType {
    /// Returns the POSIX permission mode bits (`0o644` for writable userns/oom files).
    #[must_use]
    pub const fn mode_bits(self) -> u16 {
        match self {
            Self::Setgroups | Self::UidMap | Self::GidMap | Self::OomScoreAdj => 0o644,
            _ => 0o444,
        }
    }

    /// Returns whether this entry is a `/proc/<pid>/ns/*` magic symlink.
    #[must_use]
    pub const fn is_ns_link(self) -> bool {
        matches!(
            self,
            Self::NsMnt
                | Self::NsUser
                | Self::NsUts
                | Self::NsIpc
                | Self::NsPid
                | Self::NsNet
                | Self::NsCgroup
        )
    }

    /// Returns the `/proc/<pid>/ns/<kind>` link prefix for namespace entries.
    #[must_use]
    pub const fn ns_kind_name(self) -> Option<&'static str> {
        match self {
            Self::NsCgroup => Some("cgroup"),
            Self::NsIpc => Some("ipc"),
            Self::NsMnt => Some("mnt"),
            Self::NsNet => Some("net"),
            Self::NsPid => Some("pid"),
            Self::NsUser => Some("user"),
            Self::NsUts => Some("uts"),
            _ => None,
        }
    }

    /// Returns the Linux init namespace inode number for namespace entries.
    #[must_use]
    pub const fn init_ns_ino(self) -> Option<u64> {
        match self {
            Self::NsCgroup => Some(INIT_CGROUP_NS_INO),
            Self::NsIpc => Some(INIT_IPC_NS_INO),
            Self::NsMnt => Some(INIT_MNT_NS_INO),
            Self::NsNet => Some(INIT_NET_NS_INO),
            Self::NsPid => Some(INIT_PID_NS_INO),
            Self::NsUser => Some(INIT_USER_NS_INO),
            Self::NsUts => Some(INIT_UTS_NS_INO),
            _ => None,
        }
    }

    /// Returns whether this entry is exposed as a symbolic link.
    #[must_use]
    pub const fn is_symlink(self) -> bool {
        matches!(self, Self::Cwd | Self::Root | Self::Exe) || self.is_ns_link()
    }
}

impl FromStr for TaskFileType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "status" => Ok(Self::Status),
            "comm" => Ok(Self::Comm),
            "cmdline" => Ok(Self::Cmdline),
            "state" => Ok(Self::State),
            "stat" => Ok(Self::Stat),
            "cwd" => Ok(Self::Cwd),
            "root" => Ok(Self::Root),
            "maps" => Ok(Self::Maps),
            "exe" => Ok(Self::Exe),
            "cgroup" => Ok(Self::Cgroup),
            "setgroups" => Ok(Self::Setgroups),
            "uid_map" => Ok(Self::UidMap),
            "gid_map" => Ok(Self::GidMap),
            "oom_score_adj" => Ok(Self::OomScoreAdj),
            "mountinfo" => Ok(Self::Mountinfo),
            _ => Err(()),
        }
    }
}

/// Errors produced when parsing `setgroups` / `uid_map` / `gid_map` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcMapError {
    /// Malformed syntax, zero count, invalid id, or arithmetic overflow.
    InvalidValue,
    /// Write disallowed by current user-namespace state.
    NotPermitted,
}

/// Parsed single-line user-namespace ID mapping `(inside, outside, count)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdMapEntry {
    /// Starting ID inside the user namespace.
    pub inside: u32,
    /// Starting ID in the parent/host namespace.
    pub outside: u32,
    /// Length of the mapped ID range (`> 0`).
    pub count: u32,
}

/// Parses and validates a `setgroups` write (`"deny"` or `"allow"`).
pub fn parse_setgroups(text: &str) -> Result<bool, ProcMapError> {
    match text.trim() {
        "deny" => Ok(true),
        "allow" => Ok(false),
        _ => Err(ProcMapError::InvalidValue),
    }
}

/// Parses and validates a `/proc/<pid>/oom_score_adj` write (`-1000..=1000`).
pub fn parse_oom_score_adj(text: &str) -> Result<i32, ProcMapError> {
    let val: i32 = text
        .trim()
        .parse()
        .map_err(|_| ProcMapError::InvalidValue)?;
    if !(-1000..=1000).contains(&val) {
        return Err(ProcMapError::InvalidValue);
    }
    Ok(val)
}

/// Parses and validates a single `uid_map` / `gid_map` range line.
pub fn parse_id_map(text: &str) -> Result<IdMapEntry, ProcMapError> {
    let mut parts = text.split_whitespace();
    let inside: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(ProcMapError::InvalidValue)?;
    let outside: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(ProcMapError::InvalidValue)?;
    let count: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(ProcMapError::InvalidValue)?;
    if count == 0
        || inside == u32::MAX
        || outside == u32::MAX
        || inside.checked_add(count).is_none()
        || outside.checked_add(count).is_none()
        || parts.next().is_some()
    {
        return Err(ProcMapError::InvalidValue);
    }
    Ok(IdMapEntry {
        inside,
        outside,
        count,
    })
}

/// Formats `n` as right-aligned space-padded 10-column decimal ASCII.
#[inline]
fn write_u32_pad10(mut n: u32, dst: &mut [u8; 10]) {
    let mut i = 10usize;
    loop {
        i -= 1;
        dst[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    while i > 0 {
        i -= 1;
        dst[i] = b' ';
    }
}

/// Formats `n` as unpadded base-10 ASCII into `buf` and returns the populated slice.
#[inline]
fn format_u64_dec(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    core::str::from_utf8(&buf[i..]).expect("ASCII decimal digits")
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Formats `n` as lowercase hex ASCII (at least `min_width` zero-padded digits).
#[inline]
fn write_u64_hex(mut n: u64, min_width: usize, dst: &mut [u8; 16]) -> usize {
    let mut i = dst.len();
    let mut digits = 0usize;
    loop {
        i -= 1;
        dst[i] = HEX_LOWER[(n & 0x0f) as usize];
        n >>= 4;
        digits += 1;
        if n == 0 && digits >= min_width {
            break;
        }
    }
    i
}

/// Formats a `/proc/<pid>/uid_map` or `gid_map` line into a stack buffer
/// without heap allocation, always returning `33`.
pub fn format_id_map_into(entry: Option<(u32, u32, u32)>, out: &mut [u8; 33]) -> usize {
    if let Some((ins, outs, cnt)) = entry {
        let mut col = [0u8; 10];
        write_u32_pad10(ins, &mut col);
        out[0..10].copy_from_slice(&col);
        out[10] = b' ';
        write_u32_pad10(outs, &mut col);
        out[11..21].copy_from_slice(&col);
        out[21] = b' ';
        write_u32_pad10(cnt, &mut col);
        out[22..32].copy_from_slice(&col);
        out[32] = b'\n';
    } else {
        out.copy_from_slice(b"         0          0 4294967295\n");
    }
    33
}

/// Formats a `/proc/<pid>/uid_map` or `gid_map` line.
#[must_use]
pub fn format_id_map(entry: Option<(u32, u32, u32)>) -> String {
    let mut buf = [0u8; 33];
    let n = format_id_map_into(entry, &mut buf);
    let s = core::str::from_utf8(&buf[..n]).expect("ASCII id_map line");
    String::from(s)
}

/// Formats `/proc/<pid>/status`.
#[must_use]
pub fn format_status(
    name: &str,
    state: &str,
    tgid: u32,
    fd_size: usize,
    pid: u32,
    threads: usize,
) -> String {
    let mut out = String::with_capacity(64 + name.len() + state.len());
    let mut num = [0u8; 20];
    out.push_str("Name:\t");
    out.push_str(name);
    out.push_str("\nState:\t");
    out.push_str(state);
    out.push_str("\nTgid:\t");
    out.push_str(format_u64_dec(u64::from(tgid), &mut num));
    out.push_str("\nFDSize:\t");
    out.push_str(format_u64_dec(fd_size as u64, &mut num));
    out.push_str("\nPid:\t");
    out.push_str(format_u64_dec(u64::from(pid), &mut num));
    out.push_str("\nThreads:\t");
    out.push_str(format_u64_dec(threads as u64, &mut num));
    out.push('\n');
    out
}

/// Snapshot of VMA fields formatted for `/proc/<pid>/maps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapsVmaRow<'a> {
    /// Start virtual address.
    pub start: usize,
    /// End virtual address.
    pub end: usize,
    /// Readable flag.
    pub read: bool,
    /// Writable flag.
    pub write: bool,
    /// Executable flag.
    pub execute: bool,
    /// Shared (`s`) vs private (`p`).
    pub shared: bool,
    /// Backing file offset.
    pub file_offset: u64,
    /// Display name (path or `[stack]`, etc.).
    pub name: &'a str,
}

/// Appends one formatted `/proc/<pid>/maps` line to `out` without
/// intermediate heap allocation.
pub fn push_maps_line(out: &mut String, row: &MapsVmaRow<'_>) {
    let mut prefix = [0u8; 80];
    let mut hex = [0u8; 16];
    let mut pos = 0usize;

    let s_idx = write_u64_hex(row.start as u64, 1, &mut hex);
    let s_len = hex.len() - s_idx;
    prefix[pos..pos + s_len].copy_from_slice(&hex[s_idx..]);
    pos += s_len;
    prefix[pos] = b'-';
    pos += 1;

    let e_idx = write_u64_hex(row.end as u64, 1, &mut hex);
    let e_len = hex.len() - e_idx;
    prefix[pos..pos + e_len].copy_from_slice(&hex[e_idx..]);
    pos += e_len;

    prefix[pos] = b' ';
    prefix[pos + 1] = if row.read { b'r' } else { b'-' };
    prefix[pos + 2] = if row.write { b'w' } else { b'-' };
    prefix[pos + 3] = if row.execute { b'x' } else { b'-' };
    prefix[pos + 4] = if row.shared { b's' } else { b'p' };
    prefix[pos + 5] = b' ';
    pos += 6;

    let o_idx = write_u64_hex(row.file_offset, 10, &mut hex);
    let o_len = hex.len() - o_idx;
    prefix[pos..pos + o_len].copy_from_slice(&hex[o_idx..]);
    pos += o_len;

    prefix[pos..pos + 20].copy_from_slice(&[b' '; 20]);
    pos += 20;

    out.reserve(pos + row.name.len() + 1);
    out.push_str(core::str::from_utf8(&prefix[..pos]).expect("ASCII maps prefix"));
    out.push_str(row.name);
    out.push('\n');
}

/// Maximum number of mount entries emitted in `/proc/mounts` and `/proc/<pid>/mountinfo`.
pub const MAX_MOUNTINFO_ENTRIES: usize = 256;

/// Maximum serialized byte size for `/proc/mounts` and `/proc/<pid>/mountinfo` (`CWE-400`).
pub const MAX_MOUNTINFO_BYTES: usize = 64 * 1024;

/// Maximum unescaped byte length processed for any single mount field (`CWE-400`).
pub const MAX_MOUNT_FIELD_LEN: usize = 1024;

/// Maximum normalized length of `/proc/sys/kernel/modprobe`.
pub const MAX_MODPROBE_PATH_LEN: usize = 255;

/// Input descriptor for one `/proc/mounts` or `/proc/<pid>/mountinfo` line.
#[derive(Clone, Copy, Debug)]
pub struct MountInfoRow<'a> {
    /// Unique mount ID within the mount table.
    pub mount_id: u64,
    /// Parent mount ID (`0` for root mount).
    pub parent_id: u64,
    /// Device major number (`0` for virtual filesystems).
    pub dev_major: u32,
    /// Device minor number.
    pub dev_minor: u32,
    /// Root path within the mounted filesystem (usually `"/"`).
    pub root: &'a str,
    /// Mount point path relative to the namespace root.
    pub mount_point: &'a str,
    /// Whether the mount is read-only (`MS_RDONLY`).
    pub read_only: bool,
    /// Whether execution is disallowed (`MS_NOEXEC`).
    pub noexec: bool,
    /// Filesystem type name (e.g. `"proc"`, `"tmpfs"`, `"ext4"`).
    pub fstype: &'a str,
    /// Mount source device or `"none"`.
    pub source: &'a str,
    /// Optional superblock options (empty string defaults to `rw`/`ro`).
    pub super_opts: &'a str,
}

/// Maps a Linux filesystem superblock magic constant to its canonical `fstype` name.
#[must_use]
pub const fn infer_fstype_from_magic(magic: u64) -> &'static str {
    match magic {
        0x9fa0 => "proc",
        0x6265_6572 => "sysfs",
        0x0102_1994 => "tmpfs",
        0x1373 => "devtmpfs",
        0xef53 => "ext4",
        0x7371_7368 => "squashfs",
        0x2fc1_2fc1 => "zfs",
        0x6367_7270 => "cgroup2",
        0x8584_58f6 => "ramfs",
        0x1cd1 => "devpts",
        0x794c_7630 => "overlay",
        0xca45_1a4e => "bcachefs",
        0xf2f5_2010 => "f2fs",
        0x5846_5342 => "xfs",
        0x4d44 => "vfat",
        _ => "unknown",
    }
}

/// Returns `true` if `b` must be octal-escaped in `/proc/mounts` and `mountinfo` fields.
#[inline]
#[must_use]
pub const fn needs_mount_escape(b: u8) -> bool {
    b <= 0x20 || b == b'\\' || b >= 0x7f
}

/// Writes `b` as a 4-byte Linux octal escape sequence `\ooo` into `dst`.
#[inline]
pub const fn encode_octal_escape(b: u8) -> [u8; 4] {
    [
        b'\\',
        b'0' + ((b >> 6) & 0x07),
        b'0' + ((b >> 3) & 0x07),
        b'0' + (b & 0x07),
    ]
}

/// Appends a mount field to `out` with Linux octal escaping (`\040`, `\011`,
/// `\012`, `\134`, and all control/DEL/non-ASCII bytes), bounded to
/// [`MAX_MOUNT_FIELD_LEN`] input bytes (`CWE-116`, `CWE-150`, `CWE-400`).
pub fn push_escaped_mount_field(out: &mut String, field: &str) {
    let bytes = field.as_bytes();
    let limit = bytes.len().min(MAX_MOUNT_FIELD_LEN);
    let mut i = 0usize;
    while i < limit {
        let b = bytes[i];
        if needs_mount_escape(b) {
            let esc = encode_octal_escape(b);
            out.push_str(core::str::from_utf8(&esc).expect("ASCII octal escape"));
        } else {
            out.push(b as char);
        }
        i += 1;
    }
}

fn push_mount_opts(out: &mut String, read_only: bool, noexec: bool) {
    out.push_str(if read_only { "ro" } else { "rw" });
    if noexec {
        out.push_str(",noexec");
    }
}

fn format_mountinfo_line_buf(row: &MountInfoRow<'_>) -> String {
    let mut line = String::with_capacity(96);
    let mut num = [0u8; 20];
    line.push_str(format_u64_dec(row.mount_id, &mut num));
    line.push(' ');
    line.push_str(format_u64_dec(row.parent_id, &mut num));
    line.push(' ');
    line.push_str(format_u64_dec(u64::from(row.dev_major), &mut num));
    line.push(':');
    line.push_str(format_u64_dec(u64::from(row.dev_minor), &mut num));
    line.push(' ');
    if row.root.is_empty() {
        line.push('/');
    } else {
        push_escaped_mount_field(&mut line, row.root);
    }
    line.push(' ');
    if row.mount_point.is_empty() {
        line.push('/');
    } else {
        push_escaped_mount_field(&mut line, row.mount_point);
    }
    line.push(' ');
    push_mount_opts(&mut line, row.read_only, row.noexec);
    line.push_str(" - ");
    if row.fstype.is_empty() {
        line.push_str("unknown");
    } else {
        push_escaped_mount_field(&mut line, row.fstype);
    }
    line.push(' ');
    if row.source.is_empty() {
        line.push_str("none");
    } else {
        push_escaped_mount_field(&mut line, row.source);
    }
    line.push(' ');
    if row.super_opts.is_empty() {
        line.push_str(if row.read_only { "ro" } else { "rw" });
    } else {
        push_escaped_mount_field(&mut line, row.super_opts);
    }
    line.push('\n');
    line
}

/// Appends one formatted `/proc/<pid>/mountinfo` line if it fits within
/// [`MAX_MOUNTINFO_BYTES`]. Returns `false` without modifying `out` when full.
pub fn push_mountinfo_line(out: &mut String, row: &MountInfoRow<'_>) -> bool {
    let line = format_mountinfo_line_buf(row);
    match out.len().checked_add(line.len()) {
        Some(total) if total <= MAX_MOUNTINFO_BYTES => {
            out.push_str(&line);
            true
        }
        _ => false,
    }
}

/// Appends one formatted `/proc/mounts` line if it fits within
/// [`MAX_MOUNTINFO_BYTES`]. Returns `false` without modifying `out` when full.
pub fn push_proc_mounts_line(out: &mut String, row: &MountInfoRow<'_>) -> bool {
    let mut line = String::with_capacity(64);
    if row.source.is_empty() {
        line.push_str("none");
    } else {
        push_escaped_mount_field(&mut line, row.source);
    }
    line.push(' ');
    if row.mount_point.is_empty() {
        line.push('/');
    } else {
        push_escaped_mount_field(&mut line, row.mount_point);
    }
    line.push(' ');
    if row.fstype.is_empty() {
        line.push_str("unknown");
    } else {
        push_escaped_mount_field(&mut line, row.fstype);
    }
    line.push(' ');
    push_mount_opts(&mut line, row.read_only, row.noexec);
    line.push_str(" 0 0\n");
    match out.len().checked_add(line.len()) {
        Some(total) if total <= MAX_MOUNTINFO_BYTES => {
            out.push_str(&line);
            true
        }
        _ => false,
    }
}

/// Snapshot metadata for one active mount exposed through `/proc/mounts` and `/proc/<pid>/mountinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountRecord {
    /// Unique mount identifier.
    pub mount_id: u64,
    /// Parent mount identifier (`0` for root).
    pub parent_id: u64,
    /// Backing filesystem identifier.
    pub fs_id: u64,
    /// Mount point key `(fs_id, inode_id)`.
    pub mount_point_key: (u64, u64),
    /// Mount point path (e.g. `"/"`, `"/proc"`).
    pub mount_point: String,
    /// Mount source string (e.g. `"none"`, `"tmpfs"`).
    pub source: String,
    /// Filesystem type name (e.g. `"proc"`, `"sysfs"`, `"tmpfs"`).
    pub fstype: String,
    /// Whether mounted read-only.
    pub read_only: bool,
    /// Whether mounted `MS_NOEXEC`.
    pub noexec: bool,
}

impl MountRecord {
    /// Borrows this record as a [`MountInfoRow`] for formatting.
    #[must_use]
    pub fn as_row(&self) -> MountInfoRow<'_> {
        MountInfoRow {
            mount_id: self.mount_id,
            parent_id: self.parent_id,
            dev_major: 0,
            dev_minor: (self.fs_id & 0xffff_ffff) as u32,
            root: "/",
            mount_point: &self.mount_point,
            read_only: self.read_only,
            noexec: self.noexec,
            fstype: &self.fstype,
            source: &self.source,
            super_opts: "",
        }
    }
}

/// Registration input for [`MountTable::record`].
#[derive(Clone, Copy, Debug)]
pub struct MountMeta<'a> {
    /// Mount point key `(fs_id, inode_id)`.
    pub mount_point_key: (u64, u64),
    /// Backing filesystem identifier.
    pub fs_id: u64,
    /// Filesystem superblock magic constant.
    pub magic: u64,
    /// Explicit filesystem type name, if known.
    pub fstype: Option<&'a str>,
    /// Explicit mount point path, if known.
    pub mount_point: Option<&'a str>,
    /// Explicit mount source label, if known.
    pub source: Option<&'a str>,
    /// Whether `MS_NOEXEC` applies to `fs_id`.
    pub noexec: bool,
}

/// Bounded mount metadata table for `/proc/mounts` and `/proc/<pid>/mountinfo`.
#[derive(Debug)]
pub struct MountTable {
    records: BTreeMap<(u64, u64), MountRecord>,
    next_mount_id: u64,
}

impl Default for MountTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MountTable {
    /// Creates an empty mount table starting at `mount_id = 1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            next_mount_id: 1,
        }
    }

    /// Returns whether `key` is already tracked.
    #[must_use]
    pub fn contains(&self, key: &(u64, u64)) -> bool {
        self.records.contains_key(key)
    }

    /// Inserts or updates a mount record, bounded to [`MAX_MOUNTINFO_ENTRIES`].
    pub fn record(&mut self, meta: MountMeta<'_>) {
        let existing_id = self.records.get(&meta.mount_point_key).map(|r| r.mount_id);
        if existing_id.is_none() && self.records.len() >= MAX_MOUNTINFO_ENTRIES {
            return;
        }
        let mount_id = existing_id.unwrap_or_else(|| {
            let id = self.next_mount_id;
            self.next_mount_id = self.next_mount_id.saturating_add(1);
            id
        });
        let parent_id = if meta.mount_point == Some("/") { 0 } else { 1 };
        let ft = meta
            .fstype
            .unwrap_or_else(|| infer_fstype_from_magic(meta.magic));
        let mp = meta.mount_point.unwrap_or(match ft {
            "proc" => "/proc",
            "sysfs" => "/sys",
            "devtmpfs" | "devfs" => "/dev",
            "tmpfs" => "/tmp",
            _ => "/",
        });
        let src = meta.source.unwrap_or(ft);
        self.records.insert(
            meta.mount_point_key,
            MountRecord {
                mount_id,
                parent_id,
                fs_id: meta.fs_id,
                mount_point_key: meta.mount_point_key,
                mount_point: String::from(mp),
                source: String::from(src),
                fstype: String::from(ft),
                read_only: ft == "squashfs",
                noexec: meta.noexec,
            },
        );
    }

    /// Removes the record for `key`.
    pub fn remove(&mut self, key: &(u64, u64)) {
        self.records.remove(key);
    }

    /// Updates the display path and source recorded for `key`.
    pub fn set_label(&mut self, key: &(u64, u64), mount_point: &str, source: &str) {
        if let Some(rec) = self.records.get_mut(key) {
            rec.mount_point = String::from(mount_point);
            rec.source = String::from(source);
        }
    }

    /// Returns records sorted by `mount_id`, optionally filtered by a namespace key predicate.
    #[must_use]
    pub fn snapshot(&self, visible: impl Fn(&(u64, u64), &str) -> bool) -> Vec<MountRecord> {
        let mut out: Vec<MountRecord> = self
            .records
            .values()
            .filter(|r| visible(&r.mount_point_key, &r.mount_point))
            .cloned()
            .collect();
        out.sort_by_key(|r| r.mount_id);
        out
    }

    /// Renders `/proc/mounts` lines for `records`, bounded by entry and byte caps.
    #[must_use]
    pub fn render_mounts(records: &[MountRecord]) -> Vec<u8> {
        let mut out = String::new();
        for rec in records.iter().take(MAX_MOUNTINFO_ENTRIES) {
            if !push_proc_mounts_line(&mut out, &rec.as_row()) {
                break;
            }
        }
        out.into_bytes()
    }

    /// Renders `/proc/<pid>/mountinfo` lines for `records`, bounded by entry and byte caps.
    #[must_use]
    pub fn render_mountinfo(records: &[MountRecord]) -> Vec<u8> {
        let mut out = String::new();
        for rec in records.iter().take(MAX_MOUNTINFO_ENTRIES) {
            if !push_mountinfo_line(&mut out, &rec.as_row()) {
                break;
            }
        }
        out.into_bytes()
    }
}

/// Extracts the numeric descriptor from `/proc/self/fd/<n>` or `/proc/thread-self/fd/<n>`.
#[must_use]
pub fn parse_proc_fd_link(raw: &str) -> Option<u32> {
    let rest = raw
        .strip_prefix("/proc/self/fd/")
        .or_else(|| raw.strip_prefix("/proc/thread-self/fd/"))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok().filter(|&n| n <= i32::MAX as u32)
}

/// Validates a raw `/proc/sys/kernel/modprobe` byte payload without allocation.
///
/// Accepts either an empty slice (optionally a single trailing `\n`) or an
/// absolute path of at most [`MAX_MODPROBE_PATH_LEN`] bytes containing no NUL
/// or ASCII control characters (`< 0x20` or `0x7f`).
pub fn validate_modprobe_bytes(raw: &[u8]) -> Result<&[u8], ProcMapError> {
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(raw);
    if trimmed.len() > MAX_MODPROBE_PATH_LEN {
        return Err(ProcMapError::InvalidValue);
    }
    if trimmed.is_empty() {
        return Ok(trimmed);
    }
    if trimmed[0] != b'/' || trimmed.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(ProcMapError::InvalidValue);
    }
    Ok(trimmed)
}

/// Length of an RFC 4122 lowercase UUID string plus trailing `\n` (`8-4-4-4-12\n`).
pub const BOOT_ID_UUID_LEN: usize = 37;

/// Static file names exposed under `/proc/sys/kernel`.
pub const PROC_SYS_KERNEL_ENTRIES: &[&str] = &["modprobe", "domainname", "hostname"];

/// Formats 16 entropy bytes as an RFC 4122 version-4, variant-1 lowercase UUID
/// followed by `\n` (the `/proc/sys/kernel/random/boot_id` wire format).
#[must_use]
pub fn format_boot_id_v4(mut bytes: [u8; 16]) -> [u8; BOOT_ID_UUID_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = [b'-'; BOOT_ID_UUID_LEN];
    let mut pos = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            pos += 1;
        }
        out[pos] = HEX[(b >> 4) as usize];
        out[pos + 1] = HEX[(b & 0x0f) as usize];
        pos += 2;
    }
    out[BOOT_ID_UUID_LEN - 1] = b'\n';
    out
}

/// Directory level within the static `/proc/sys` subtree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcSysDir {
    /// `/proc/sys`.
    Root,
    /// `/proc/sys/kernel`.
    Kernel,
    /// `/proc/sys/kernel/random`.
    KernelRandom,
    /// `/proc/sys/net`.
    SysNet,
    /// `/proc/sys/net/ipv4`.
    SysNetIpv4,
    /// `/proc/sys/net/ipv6`.
    SysNetIpv6,
    /// `/proc/sys/fs`.
    Fs,
    /// `/proc/sys/fs/inotify`.
    FsInotify,
    /// `/proc/sys/vm`.
    Vm,
    /// `/proc/net`.
    Net,
}

/// Entry resolved by [`ProcSysDir::lookup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcSysChild {
    /// Nested static directory.
    Dir(ProcSysDir),
    /// Static sysctl file node.
    Sysctl(SysctlKind),
}

impl ProcSysChild {
    /// Path segments relative to `/proc` for deterministic inode ID hashing.
    #[must_use]
    pub const fn segments(self) -> &'static [&'static str] {
        match self {
            Self::Dir(d) => d.segments(),
            Self::Sysctl(k) => k.segments(),
        }
    }

    /// Returns `true` when this child is a directory.
    #[must_use]
    pub const fn is_dir(self) -> bool {
        matches!(self, Self::Dir(_))
    }
}

impl ProcSysDir {
    /// Parent directory within the static `/proc/sys` tree, or `None` when
    /// the parent is `/proc` itself.
    #[must_use]
    pub const fn parent(self) -> Option<Self> {
        match self {
            Self::Root | Self::Net => None,
            Self::Kernel | Self::SysNet | Self::Fs | Self::Vm => Some(Self::Root),
            Self::KernelRandom => Some(Self::Kernel),
            Self::SysNetIpv4 | Self::SysNetIpv6 => Some(Self::SysNet),
            Self::FsInotify => Some(Self::Fs),
        }
    }

    /// Resolves a single child name within this directory.
    #[must_use]
    pub fn lookup(self, name: &str) -> Option<ProcSysChild> {
        if name == "." {
            return Some(ProcSysChild::Dir(self));
        }
        if name == ".." {
            return self.parent().map(ProcSysChild::Dir);
        }
        match (self, name) {
            (Self::Root, "kernel") => Some(ProcSysChild::Dir(Self::Kernel)),
            (Self::Root, "net") => Some(ProcSysChild::Dir(Self::SysNet)),
            (Self::Root, "fs") => Some(ProcSysChild::Dir(Self::Fs)),
            (Self::Root, "vm") => Some(ProcSysChild::Dir(Self::Vm)),
            (Self::Kernel, "random") => Some(ProcSysChild::Dir(Self::KernelRandom)),
            (Self::Kernel, n) => SysctlKind::from_name(n).map(ProcSysChild::Sysctl),
            (Self::KernelRandom, "boot_id") => Some(ProcSysChild::Sysctl(SysctlKind::BootId)),
            (Self::KernelRandom, "entropy_avail") => {
                Some(ProcSysChild::Sysctl(SysctlKind::EntropyAvail))
            }
            (Self::SysNet, "ipv4") => Some(ProcSysChild::Dir(Self::SysNetIpv4)),
            (Self::SysNet, "ipv6") => Some(ProcSysChild::Dir(Self::SysNetIpv6)),
            (Self::Fs, "inotify") => Some(ProcSysChild::Dir(Self::FsInotify)),
            (Self::Fs, n) => {
                NumericSysctl::from_fs_name(n).map(|k| ProcSysChild::Sysctl(SysctlKind::Numeric(k)))
            }
            (Self::FsInotify, n) => NumericSysctl::from_inotify_name(n)
                .map(|k| ProcSysChild::Sysctl(SysctlKind::Numeric(k))),
            (Self::Vm, n) => {
                NumericSysctl::from_vm_name(n).map(|k| ProcSysChild::Sysctl(SysctlKind::Numeric(k)))
            }
            (Self::Net, "dev") => Some(ProcSysChild::Sysctl(SysctlKind::NetDev)),
            _ => None,
        }
    }

    /// Path segments relative to `/proc` for deterministic inode ID hashing.
    #[must_use]
    pub const fn segments(self) -> &'static [&'static str] {
        match self {
            Self::Root => &["sys"],
            Self::Kernel => &["sys", "kernel"],
            Self::KernelRandom => &["sys", "kernel", "random"],
            Self::SysNet => &["sys", "net"],
            Self::SysNetIpv4 => &["sys", "net", "ipv4"],
            Self::SysNetIpv6 => &["sys", "net", "ipv6"],
            Self::Fs => &["sys", "fs"],
            Self::FsInotify => &["sys", "fs", "inotify"],
            Self::Vm => &["sys", "vm"],
            Self::Net => &["net"],
        }
    }

    /// Static `(name, child)` directory entries for `readdir()`.
    #[must_use]
    pub const fn entries(self) -> &'static [(&'static str, ProcSysChild)] {
        match self {
            Self::Root => &[
                ("kernel", ProcSysChild::Dir(Self::Kernel)),
                ("net", ProcSysChild::Dir(Self::SysNet)),
                ("fs", ProcSysChild::Dir(Self::Fs)),
                ("vm", ProcSysChild::Dir(Self::Vm)),
            ],
            Self::Kernel => &[
                ("modprobe", ProcSysChild::Sysctl(SysctlKind::Modprobe)),
                ("domainname", ProcSysChild::Sysctl(SysctlKind::Domainname)),
                ("hostname", ProcSysChild::Sysctl(SysctlKind::Hostname)),
                ("random", ProcSysChild::Dir(Self::KernelRandom)),
            ],
            Self::KernelRandom => &[
                ("boot_id", ProcSysChild::Sysctl(SysctlKind::BootId)),
                (
                    "entropy_avail",
                    ProcSysChild::Sysctl(SysctlKind::EntropyAvail),
                ),
            ],
            Self::SysNet => &[
                ("ipv4", ProcSysChild::Dir(Self::SysNetIpv4)),
                ("ipv6", ProcSysChild::Dir(Self::SysNetIpv6)),
            ],
            Self::SysNetIpv4 | Self::SysNetIpv6 => &[],
            Self::Fs => &[
                (
                    "file-max",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::FsFileMax)),
                ),
                (
                    "nr_open",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::FsNrOpen)),
                ),
                (
                    "pipe-max-size",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::FsPipeMaxSize)),
                ),
                (
                    "suid_dumpable",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::FsSuidDumpable)),
                ),
                ("inotify", ProcSysChild::Dir(Self::FsInotify)),
            ],
            Self::FsInotify => &[
                (
                    "max_user_watches",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::InotifyMaxUserWatches)),
                ),
                (
                    "max_user_instances",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(
                        NumericSysctl::InotifyMaxUserInstances,
                    )),
                ),
                (
                    "max_user_queued_events",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(
                        NumericSysctl::InotifyMaxUserQueuedEvents,
                    )),
                ),
            ],
            Self::Vm => &[
                (
                    "max_map_count",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::VmMaxMapCount)),
                ),
                (
                    "overcommit_memory",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::VmOvercommitMemory)),
                ),
                (
                    "swappiness",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::VmSwappiness)),
                ),
                (
                    "dirty_ratio",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(NumericSysctl::VmDirtyRatio)),
                ),
                (
                    "dirty_background_ratio",
                    ProcSysChild::Sysctl(SysctlKind::Numeric(
                        NumericSysctl::VmDirtyBackgroundRatio,
                    )),
                ),
            ],
            Self::Net => &[("dev", ProcSysChild::Sysctl(SysctlKind::NetDev))],
        }
    }
}

/// Supported files under `/proc/sys` and `/proc/net`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysctlKind {
    /// `/proc/sys/kernel/modprobe`.
    Modprobe,
    /// `/proc/sys/kernel/domainname`.
    Domainname,
    /// `/proc/sys/kernel/hostname`.
    Hostname,
    /// `/proc/sys/kernel/random/boot_id` (read-only).
    BootId,
    /// `/proc/sys/kernel/random/entropy_avail` (read-only).
    EntropyAvail,
    /// `/proc/net/dev` (read-only).
    NetDev,
    /// Bounded atomic-backed numeric sysctl under `/proc/sys/{fs,fs/inotify,vm}`.
    Numeric(NumericSysctl),
}

impl SysctlKind {
    /// Maps a `/proc/sys/kernel/<name>` segment to a [`SysctlKind`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "modprobe" => Some(Self::Modprobe),
            "domainname" => Some(Self::Domainname),
            "hostname" => Some(Self::Hostname),
            _ => None,
        }
    }

    /// Path segments relative to `/proc` for deterministic inode ID hashing.
    #[must_use]
    pub const fn segments(self) -> &'static [&'static str] {
        match self {
            Self::Modprobe => &["sys", "kernel", "modprobe"],
            Self::Domainname => &["sys", "kernel", "domainname"],
            Self::Hostname => &["sys", "kernel", "hostname"],
            Self::BootId => &["sys", "kernel", "random", "boot_id"],
            Self::EntropyAvail => &["sys", "kernel", "random", "entropy_avail"],
            Self::NetDev => &["net", "dev"],
            Self::Numeric(n) => n.segments(),
        }
    }

    /// Returns `true` for read-only sysctl nodes.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::BootId | Self::EntropyAvail | Self::NetDev)
    }

    /// POSIX permission bits for this sysctl node.
    #[must_use]
    pub const fn mode(self) -> u16 {
        if self.is_read_only() { 0o444 } else { 0o644 }
    }

    /// Returns formatted bytes for static or atomic-backed numeric sysctls.
    #[must_use]
    pub fn read_value(self) -> Option<Vec<u8>> {
        match self {
            Self::Numeric(n) => Some(n.read_bytes()),
            _ => sys_info::read_static_sysctl(self),
        }
    }

    /// Handles a write directly when this node is atomic-backed numeric.
    /// Returns `Ok(true)` if stored, `Ok(false)` if caller should handle as string.
    pub fn write_numeric(self, buf: &[u8]) -> Result<bool, ProcMapError> {
        match self {
            Self::Numeric(n) => {
                let val = n.parse_write(buf)?;
                n.store(val)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Formats a sysctl value with trailing newline and copies the requested slice into `buf`.
    #[must_use]
    pub fn read_into(self, cur: &str, offset: u64, buf: &mut [u8]) -> usize {
        let out = if cur.is_empty() && self == Self::Domainname {
            String::from("(none)\n")
        } else {
            let mut s = String::from(cur);
            s.push('\n');
            s
        };
        task_fmt::copy_slice_at(out.as_bytes(), offset, buf)
    }

    /// Validates a raw write payload for this sysctl node.
    pub fn validate_write(self, buf: &[u8]) -> Result<String, ProcMapError> {
        if self.is_read_only() {
            return Err(ProcMapError::NotPermitted);
        }
        let raw = core::str::from_utf8(buf).map_err(|_| ProcMapError::InvalidValue)?;
        match self {
            Self::Modprobe => validate_modprobe_path(raw),
            Self::Domainname | Self::Hostname => validate_uts_sysctl_name(raw),
            Self::Numeric(n) => {
                let val = n.parse_write(buf)?;
                Ok(alloc::string::ToString::to_string(&val))
            }
            Self::BootId | Self::EntropyAvail | Self::NetDev => Err(ProcMapError::NotPermitted),
        }
    }
}

/// Validates a `/proc/sys/kernel/{hostname,domainname}` write payload.
pub fn validate_uts_sysctl_name(raw: &str) -> Result<String, ProcMapError> {
    let trimmed = raw.trim_end_matches(['\n', '\r']);
    if trimmed.len() >= 65 || trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(ProcMapError::InvalidValue);
    }
    Ok(String::from(trimmed))
}

/// Validates a `/proc/sys/kernel/modprobe` write payload.
///
/// Accepts either an empty string (disabling usermode modprobe helpers) or an
/// absolute path of at most [`MAX_MODPROBE_PATH_LEN`] bytes containing no NUL
/// or ASCII control characters.
pub fn validate_modprobe_path(raw: &str) -> Result<String, ProcMapError> {
    let trimmed = validate_modprobe_bytes(raw.as_bytes())?;
    let s = core::str::from_utf8(trimmed).map_err(|_| ProcMapError::InvalidValue)?;
    Ok(String::from(s))
}

/// Formats `/proc/meminfo` from allocator page counts and page size.
#[must_use]
pub fn format_meminfo(total_pages: usize, free_pages: usize, page_size: usize) -> Vec<u8> {
    let total_kb = total_pages.saturating_mul(page_size) / 1024;
    let free_kb = free_pages.saturating_mul(page_size) / 1024;
    alloc::format!("MemTotal: {total_kb} kB\nMemFree: {free_kb} kB\n").into_bytes()
}

/// Formats `/proc/stat` from per-CPU 10-field counters and process summary stats.
#[must_use]
pub fn format_proc_stat(
    cpu_rows: &[[usize; 10]],
    ctxt: usize,
    btime: u64,
    processes: usize,
    running: usize,
    blocked: usize,
) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut total = [0usize; 10];
    for row in cpu_rows {
        for (dst, &src) in total.iter_mut().zip(row) {
            *dst += src;
        }
    }
    let mut out = String::new();
    let push_row = |s: &mut String, idx: Option<usize>, r: &[usize; 10]| {
        if let Some(i) = idx {
            let _ = write!(s, "cpu{i}");
        } else {
            s.push_str("cpu");
        }
        for &v in r {
            let _ = write!(s, " {v}");
        }
        s.push('\n');
    };
    push_row(&mut out, None, &total);
    for (i, r) in cpu_rows.iter().enumerate() {
        push_row(&mut out, Some(i), r);
    }
    let _ = write!(
        out,
        "ctxt {ctxt}\nbtime {btime}\nprocesses {processes}\nprocs_running {running}\nprocs_blocked {blocked}\n"
    );
    out.into_bytes()
}

/// Formats `/sys/module/kvm_amd/parameters/nested` matching actual nested-SVM state.
#[must_use]
pub const fn format_kvm_nested_param(enabled: bool) -> &'static str {
    if enabled { "Y\n" } else { "N\n" }
}

/// Static `/proc/devices` table listing character and block device majors exposed by Elysia.
pub const PROC_DEVICES_TEXT: &str = "\
Character devices:\n\
  1 mem\n\
  5 /dev/tty\n\
  5 /dev/console\n\
  5 /dev/ptmx\n\
 10 misc\n\
 13 input\n\
136 pts\n\
254 rtc\n\
\n\
Block devices:\n\
  7 loop\n\
253 virtblk\n\
";

/// Formats `/proc/devices` listing the character and block device majors exposed by Elysia.
#[must_use]
pub fn format_proc_devices() -> Vec<u8> {
    PROC_DEVICES_TEXT.as_bytes().to_vec()
}

/// Computes the next monotonic mount-table generation counter without wrapping.
#[must_use]
pub const fn next_mount_gen(cur: u64) -> u64 {
    cur.saturating_add(1)
}

/// Returns `true` when `cur` is strictly newer than a previously observed generation `seen`.
#[must_use]
pub const fn mount_gen_changed(cur: u64, seen: u64) -> bool {
    cur > seen
}

/// Per-open-file generation cursor paired with [`MountGeneration`].
pub struct MountCursor(AtomicU64);

impl MountCursor {
    /// Creates a cursor initialized to `seen`.
    #[must_use]
    pub fn new(seen: u64) -> Self {
        Self(AtomicU64::new(seen))
    }

    /// Reads the last acknowledged generation.
    #[inline]
    #[must_use]
    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

/// Monotonic mount-table generation counter backing `/proc/self/mountinfo` `POLLPRI` readiness.
pub struct MountGeneration {
    counter: AtomicU64,
}

impl Default for MountGeneration {
    fn default() -> Self {
        Self::new()
    }
}

impl MountGeneration {
    /// Creates a generation counter initialized to `0`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
        }
    }

    /// Creates a generation counter initialized to `0` under Loom.
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
        }
    }

    /// Returns the current generation with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn current(&self) -> u64 {
        self.counter.load(Ordering::Acquire)
    }

    /// Advances the generation monotonically without wrapping and returns the new value.
    #[inline]
    pub fn bump(&self) -> u64 {
        let mut cur = self.counter.load(Ordering::Acquire);
        loop {
            let next = next_mount_gen(cur);
            if next == cur {
                return cur;
            }
            match self
                .counter
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns `Some(cur)` if the generation has advanced past `seen`, otherwise `None`.
    #[inline]
    #[must_use]
    pub fn has_changed(&self, seen: u64) -> Option<u64> {
        let cur = self.current();
        if mount_gen_changed(cur, seen) {
            Some(cur)
        } else {
            None
        }
    }

    /// Creates a new [`MountCursor`] initialized to the current generation.
    #[inline]
    #[must_use]
    pub fn new_cursor(&self) -> MountCursor {
        MountCursor::new(self.current())
    }

    /// Checks or atomically acknowledges a mount-table change on `cursor`.
    ///
    /// When `consume` is `false`, performs a non-consuming readiness probe for
    /// nested `epoll` watches without advancing `cursor`.
    #[inline]
    pub fn poll_cursor(&self, cursor: &MountCursor, consume: bool) -> Option<u64> {
        if consume {
            self.poll_pri(&cursor.0)
        } else {
            self.has_changed(cursor.load())
        }
    }

    /// Atomically acknowledges a mount-table change on a per-open-file `cursor`.
    ///
    /// Returns `Some(cur)` when `self` has advanced strictly past `cursor`
    /// (never regressing `cursor` under concurrent polls), or `None` otherwise.
    #[inline]
    pub fn poll_pri(&self, cursor: &AtomicU64) -> Option<u64> {
        let mut seen = cursor.load(Ordering::Acquire);
        loop {
            let cur = self.current();
            if !mount_gen_changed(cur, seen) {
                return None;
            }
            match cursor.compare_exchange(seen, cur, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(cur),
                Err(actual) => seen = actual,
            }
        }
    }
}

/// Formats a `u32` as decimal ASCII into `buf` without heap allocation.
#[inline]
pub fn format_u32_stack(mut val: u32, buf: &mut [u8; 10]) -> &str {
    if val == 0 {
        buf[9] = b'0';
        return core::str::from_utf8(&buf[9..]).unwrap_or("0");
    }
    let mut i = buf.len();
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_file_type_parsing_and_modes() {
        assert_eq!("status".parse(), Ok(TaskFileType::Status));
        assert_eq!("uid_map".parse(), Ok(TaskFileType::UidMap));
        assert_eq!("bogus".parse::<TaskFileType>(), Err(()));
        assert_eq!(TaskFileType::UidMap.mode_bits(), 0o644);
        assert_eq!(TaskFileType::Status.mode_bits(), 0o444);
        assert!(TaskFileType::Exe.is_symlink());
        assert!(!TaskFileType::Maps.is_symlink());
        assert_eq!("mountinfo".parse(), Ok(TaskFileType::Mountinfo));
        assert_eq!(TaskFileType::Mountinfo.mode_bits(), 0o444);
        assert!(!TaskFileType::Mountinfo.is_symlink());
    }

    #[test]
    fn mountinfo_and_mounts_escape_and_bound() {
        let mut escaped = String::new();
        push_escaped_mount_field(&mut escaped, "/mnt/a b\tc\nd\\e\x07\x7f");
        assert_eq!(escaped, r"/mnt/a\040b\011c\012d\134e\007\177");
        assert!(
            escaped
                .bytes()
                .all(|b| (0x20..0x7f).contains(&b) && b != b' ' && b != b'\t' && b != b'\n')
        );

        let row = MountInfoRow {
            mount_id: 12,
            parent_id: 1,
            dev_major: 0,
            dev_minor: 5,
            root: "/",
            mount_point: "/mnt/my dir\nfake",
            read_only: false,
            noexec: true,
            fstype: "tmpfs",
            source: "tmpfs",
            super_opts: "",
        };
        let mut mi = String::new();
        assert!(push_mountinfo_line(&mut mi, &row));
        assert_eq!(
            mi,
            "12 1 0:5 / /mnt/my\\040dir\\012fake rw,noexec - tmpfs tmpfs rw\n"
        );
        assert_eq!(mi.lines().count(), 1);

        let mut pm = String::new();
        assert!(push_proc_mounts_line(&mut pm, &row));
        assert_eq!(pm, "tmpfs /mnt/my\\040dir\\012fake tmpfs rw,noexec 0 0\n");
        assert_eq!(pm.lines().count(), 1);

        // Hard byte cap prevents unbounded growth.
        let mut full = String::with_capacity(MAX_MOUNTINFO_BYTES);
        for _ in 0..MAX_MOUNTINFO_BYTES {
            full.push('x');
        }
        assert!(!push_mountinfo_line(&mut full, &row));
        assert_eq!(full.len(), MAX_MOUNTINFO_BYTES);
        assert!(!push_proc_mounts_line(&mut full, &row));
        assert_eq!(full.len(), MAX_MOUNTINFO_BYTES);

        assert_eq!(infer_fstype_from_magic(0x9fa0), "proc");
        assert_eq!(parse_proc_fd_link("/proc/self/fd/4"), Some(4));
        assert_eq!(parse_proc_fd_link("/proc/thread-self/fd/12"), Some(12));
        assert_eq!(parse_proc_fd_link("/proc/self/fd/"), None);
        assert_eq!(parse_proc_fd_link("/proc/self/fd/+4"), None);
        assert_eq!(parse_proc_fd_link("/proc/self/fd/4/sub"), None);
        assert_eq!(parse_proc_fd_link("/proc/self/fd/2147483648"), None);
        assert_eq!(parse_proc_fd_link("/run/wrappers"), None);
        assert_eq!(infer_fstype_from_magic(0x6265_6572), "sysfs");
        assert_eq!(infer_fstype_from_magic(0x0102_1994), "tmpfs");
        assert_eq!(infer_fstype_from_magic(0x1373), "devtmpfs");
        assert_eq!(infer_fstype_from_magic(0xdead_beef), "unknown");
    }

    #[test]
    fn modprobe_and_kvm_nested_validation() {
        assert_eq!(validate_modprobe_path(""), Ok(String::new()));
        assert_eq!(validate_modprobe_path("\n"), Ok(String::new()));
        assert_eq!(
            validate_modprobe_path("/sbin/modprobe\n"),
            Ok(String::from("/sbin/modprobe"))
        );
        assert_eq!(
            validate_modprobe_path("relative/modprobe"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(
            validate_modprobe_path("/sbin/mod\0probe"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(
            validate_modprobe_path("/sbin/mod\nprobe"),
            Err(ProcMapError::InvalidValue)
        );
        let too_long = alloc::format!("/{}", "a".repeat(MAX_MODPROBE_PATH_LEN));
        assert_eq!(
            validate_modprobe_path(&too_long),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(format_kvm_nested_param(true), "Y\n");
        assert_eq!(format_kvm_nested_param(false), "N\n");

        let mut table = MountTable::new();
        table.record(MountMeta {
            mount_point_key: (1, 1),
            fs_id: 1,
            magic: 0x0102_1994,
            fstype: None,
            mount_point: Some("/"),
            source: Some("root"),
            noexec: false,
        });
        table.record(MountMeta {
            mount_point_key: (2, 1),
            fs_id: 2,
            magic: 0x9fa0,
            fstype: None,
            mount_point: None,
            source: None,
            noexec: true,
        });
        table.set_label(&(2, 1), "/proc", "proc");
        let snap = table.snapshot(|_, _| true);
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].mount_id, 1);
        assert_eq!(snap[0].parent_id, 0);
        assert_eq!(snap[1].mount_id, 2);
        assert_eq!(snap[1].parent_id, 1);
        assert_eq!(snap[1].fstype, "proc");
        assert!(snap[1].noexec);
        let mounts_txt = String::from_utf8(MountTable::render_mounts(&snap)).unwrap();
        assert!(mounts_txt.contains("root / tmpfs rw 0 0\n"));
        assert!(mounts_txt.contains("proc /proc proc rw,noexec 0 0\n"));
        let mi_txt = String::from_utf8(MountTable::render_mountinfo(&snap)).unwrap();
        assert!(mi_txt.contains("1 0 0:1 / / rw - tmpfs root rw\n"));
        assert!(mi_txt.contains("2 1 0:2 / /proc rw,noexec - proc proc rw\n"));
        // Updating an existing mount preserves its mount_id (root stays 1).
        table.record(MountMeta {
            mount_point_key: (1, 1),
            fs_id: 1,
            magic: 0x0102_1994,
            fstype: Some("ext4"),
            mount_point: Some("/"),
            source: Some("ext4"),
            noexec: false,
        });
        let snap2 = table.snapshot(|_, _| true);
        assert_eq!(snap2[0].mount_id, 1);
        assert_eq!(snap2[0].fstype, "ext4");
        table.remove(&(2, 1));
        assert!(!table.contains(&(2, 1)));
    }

    #[test]
    fn oom_score_adj_parse_and_mode() {
        assert_eq!(
            "oom_score_adj".parse::<TaskFileType>(),
            Ok(TaskFileType::OomScoreAdj)
        );
        assert_eq!(TaskFileType::OomScoreAdj.mode_bits(), 0o644);
        assert_eq!(parse_oom_score_adj("0\n"), Ok(0));
        assert_eq!(parse_oom_score_adj("-1000"), Ok(-1000));
        assert_eq!(parse_oom_score_adj("1000\n"), Ok(1000));
        assert_eq!(
            parse_oom_score_adj("-1001"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(parse_oom_score_adj("1001"), Err(ProcMapError::InvalidValue));
        assert_eq!(parse_oom_score_adj("abc"), Err(ProcMapError::InvalidValue));
    }

    #[test]
    fn setgroups_and_id_map_validation_and_formatting() {
        assert_eq!(parse_setgroups("deny\n"), Ok(true));
        assert_eq!(parse_setgroups(" allow "), Ok(false));
        assert_eq!(parse_setgroups("maybe"), Err(ProcMapError::InvalidValue));

        assert_eq!(
            parse_id_map("0 1000 1\n"),
            Ok(IdMapEntry {
                inside: 0,
                outside: 1000,
                count: 1
            })
        );
        assert_eq!(parse_id_map("0 1000 0"), Err(ProcMapError::InvalidValue));
        assert_eq!(
            parse_id_map("4294967295 0 1"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(
            parse_id_map("10 20 4294967290"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(format_id_map(None), "         0          0 4294967295\n");
        assert_eq!(
            format_id_map(Some((0, 1000, 1))),
            "         0       1000          1\n"
        );
        assert_eq!(
            format_id_map(Some((u32::MAX, 0, u32::MAX))),
            alloc::format!("{:10} {:10} {:10}\n", u32::MAX, 0u32, u32::MAX)
        );
    }

    #[test]
    fn status_and_maps_formatting() {
        let s = format_status("init", "R", 1, 4, 1, 1);
        assert_eq!(
            s,
            "Name:\tinit\nState:\tR\nTgid:\t1\nFDSize:\t4\nPid:\t1\nThreads:\t1\n"
        );
        let mut m = String::new();
        push_maps_line(
            &mut m,
            &MapsVmaRow {
                start: 0x4000,
                end: 0x5000,
                read: true,
                write: false,
                execute: true,
                shared: false,
                file_offset: 0,
                name: "[text]",
            },
        );
        assert_eq!(m, "4000-5000 r-xp 0000000000                    [text]\n");

        // Edge case: max usize start/end and >10 hex digit file_offset.
        let mut edge = String::new();
        let row = MapsVmaRow {
            start: usize::MAX,
            end: usize::MAX,
            read: false,
            write: true,
            execute: false,
            shared: true,
            file_offset: u64::MAX,
            name: "[edge]",
        };
        push_maps_line(&mut edge, &row);
        assert_eq!(
            edge,
            alloc::format!(
                "{:x}-{:x} -w-s {:010x}                    {}\n",
                row.start,
                row.end,
                row.file_offset,
                row.name
            )
        );
    }

    #[test]
    #[ignore]
    fn bench_proc_fmt() {
        extern crate std;
        let t0 = std::time::Instant::now();
        let mut id_sum = 0usize;
        for i in 0..100_000u32 {
            let s = format_id_map(Some((core::hint::black_box(i), 1000 + i, 1)));
            id_sum += core::hint::black_box(s.len());
        }
        let id_us = t0.elapsed().as_micros();

        let t1 = std::time::Instant::now();
        let mut st_sum = 0usize;
        for i in 0..50_000u32 {
            let s = format_status(
                core::hint::black_box("elysia-worker"),
                "S",
                core::hint::black_box(i),
                16,
                i,
                4,
            );
            st_sum += core::hint::black_box(s.len());
        }
        let st_us = t1.elapsed().as_micros();

        let mut maps_buf = String::with_capacity(128);
        let row = MapsVmaRow {
            start: 0x7fff_1000_4000,
            end: 0x7fff_1000_9000,
            read: true,
            write: false,
            execute: true,
            shared: false,
            file_offset: 0x2000,
            name: "/usr/lib/libc.so.6",
        };
        let t2 = std::time::Instant::now();
        let mut maps_sum = 0usize;
        for i in 0..100_000usize {
            maps_buf.clear();
            let mut r = row;
            r.start = core::hint::black_box(row.start.wrapping_add(i << 12));
            push_maps_line(&mut maps_buf, &r);
            maps_sum += core::hint::black_box(maps_buf.len());
        }
        let maps_us = t2.elapsed().as_micros();
        std::println!(
            "BENCH proc_id_map_x100k_us={id_us} proc_status_x50k_us={st_us} proc_maps_line_x100k_us={maps_us} id_sum={id_sum} st_sum={st_sum} maps_sum={maps_sum}"
        );
    }

    #[test]
    fn sysctl_meminfo_and_stat_helpers() {
        assert_eq!(
            SysctlKind::from_name("modprobe"),
            Some(SysctlKind::Modprobe)
        );
        assert_eq!(
            SysctlKind::from_name("domainname"),
            Some(SysctlKind::Domainname)
        );
        assert_eq!(
            SysctlKind::from_name("hostname"),
            Some(SysctlKind::Hostname)
        );
        assert_eq!(SysctlKind::from_name("nope"), None);
        let mut buf = [0u8; 32];
        let n = SysctlKind::Domainname.read_into("", 0, &mut buf);
        assert_eq!(&buf[..n], b"(none)\n");
        let n2 = SysctlKind::Hostname.read_into("elysia", 0, &mut buf);
        assert_eq!(&buf[..n2], b"elysia\n");
        assert_eq!(
            SysctlKind::Domainname.validate_write(b"local\n"),
            Ok(String::from("local"))
        );
        assert_eq!(
            SysctlKind::Domainname.validate_write(b"bad\x00name"),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(
            SysctlKind::Domainname.validate_write(&[b'a'; 65]),
            Err(ProcMapError::InvalidValue)
        );
        assert_eq!(SysctlKind::from_name("boot_id"), None);
        assert!(SysctlKind::BootId.is_read_only());
        assert_eq!(SysctlKind::BootId.mode(), 0o444);
        assert_eq!(SysctlKind::Hostname.mode(), 0o644);
        assert_eq!(
            SysctlKind::BootId.validate_write(b"00000000-0000-4000-8000-000000000000\n"),
            Err(ProcMapError::NotPermitted)
        );
        assert_eq!(
            ProcSysDir::Root.lookup("kernel"),
            Some(ProcSysChild::Dir(ProcSysDir::Kernel))
        );
        assert_eq!(
            ProcSysDir::Kernel.lookup("random"),
            Some(ProcSysChild::Dir(ProcSysDir::KernelRandom))
        );
        assert_eq!(
            ProcSysDir::KernelRandom.lookup("boot_id"),
            Some(ProcSysChild::Sysctl(SysctlKind::BootId))
        );
        assert_eq!(ProcSysDir::KernelRandom.lookup("nope"), None);
        assert_eq!(
            ProcSysDir::Kernel.entries(),
            &[
                ("modprobe", ProcSysChild::Sysctl(SysctlKind::Modprobe)),
                ("domainname", ProcSysChild::Sysctl(SysctlKind::Domainname)),
                ("hostname", ProcSysChild::Sysctl(SysctlKind::Hostname)),
                ("random", ProcSysChild::Dir(ProcSysDir::KernelRandom)),
            ]
        );
        assert_eq!(
            ProcSysDir::KernelRandom.entries(),
            &[
                ("boot_id", ProcSysChild::Sysctl(SysctlKind::BootId)),
                (
                    "entropy_avail",
                    ProcSysChild::Sysctl(SysctlKind::EntropyAvail),
                ),
            ]
        );
        assert_eq!(
            ProcSysDir::KernelRandom.lookup("entropy_avail"),
            Some(ProcSysChild::Sysctl(SysctlKind::EntropyAvail))
        );
        assert_eq!(
            ProcSysDir::Net.lookup("dev"),
            Some(ProcSysChild::Sysctl(SysctlKind::NetDev))
        );
        assert_eq!(
            ProcSysDir::Net.entries(),
            &[("dev", ProcSysChild::Sysctl(SysctlKind::NetDev))]
        );
        assert_eq!(
            ProcSysDir::Root.lookup("net"),
            Some(ProcSysChild::Dir(ProcSysDir::SysNet))
        );
        assert_eq!(
            ProcSysDir::SysNet.lookup("ipv4"),
            Some(ProcSysChild::Dir(ProcSysDir::SysNetIpv4))
        );
        assert_eq!(
            ProcSysDir::SysNet.lookup("ipv6"),
            Some(ProcSysChild::Dir(ProcSysDir::SysNetIpv6))
        );
        assert_eq!(ProcSysDir::SysNet.lookup("nope"), None);
        assert_eq!(ProcSysDir::SysNetIpv4.segments(), &["sys", "net", "ipv4"]);
        assert_eq!(ProcSysDir::SysNetIpv6.segments(), &["sys", "net", "ipv6"]);
        assert_eq!(
            ProcSysDir::SysNet.entries(),
            &[
                ("ipv4", ProcSysChild::Dir(ProcSysDir::SysNetIpv4)),
                ("ipv6", ProcSysChild::Dir(ProcSysDir::SysNetIpv6)),
            ]
        );
        assert!(ProcSysDir::SysNetIpv4.entries().is_empty());
        assert!(ProcSysDir::SysNetIpv6.entries().is_empty());
        assert_eq!(
            ProcSysDir::Root.lookup("."),
            Some(ProcSysChild::Dir(ProcSysDir::Root))
        );
        assert_eq!(ProcSysDir::Root.lookup(".."), None);
        assert_eq!(ProcSysDir::Net.lookup(".."), None);
        assert_eq!(
            ProcSysDir::Kernel.lookup(".."),
            Some(ProcSysChild::Dir(ProcSysDir::Root))
        );
        assert_eq!(
            ProcSysDir::Fs.lookup(".."),
            Some(ProcSysChild::Dir(ProcSysDir::Root))
        );
        assert_eq!(
            ProcSysDir::Vm.lookup(".."),
            Some(ProcSysChild::Dir(ProcSysDir::Root))
        );
        assert_eq!(
            ProcSysDir::FsInotify.lookup(".."),
            Some(ProcSysChild::Dir(ProcSysDir::Fs))
        );
        assert_eq!(
            ProcSysDir::Root.lookup("fs"),
            Some(ProcSysChild::Dir(ProcSysDir::Fs))
        );
        assert_eq!(
            ProcSysDir::Root.lookup("vm"),
            Some(ProcSysChild::Dir(ProcSysDir::Vm))
        );
        assert_eq!(
            ProcSysDir::Fs.lookup("inotify"),
            Some(ProcSysChild::Dir(ProcSysDir::FsInotify))
        );
        assert_eq!(
            ProcSysDir::Fs.lookup("file-max"),
            Some(ProcSysChild::Sysctl(SysctlKind::Numeric(
                NumericSysctl::FsFileMax
            )))
        );
        assert_eq!(
            ProcSysDir::FsInotify.lookup("max_user_watches"),
            Some(ProcSysChild::Sysctl(SysctlKind::Numeric(
                NumericSysctl::InotifyMaxUserWatches
            )))
        );
        assert_eq!(
            ProcSysDir::Vm.lookup("max_map_count"),
            Some(ProcSysChild::Sysctl(SysctlKind::Numeric(
                NumericSysctl::VmMaxMapCount
            )))
        );
        assert!(PROC_TASK_DIR_ENTRIES.contains(&("ns", 1)));
        assert!(task_dir_entries(0).contains(&("task", 1)));
        assert!(!task_dir_entries(1).contains(&("task", 1)));
        assert_eq!(task_dir_entries(2), PROC_NS_DIR_ENTRIES);
        assert_eq!(
            PROC_NS_DIR_ENTRIES,
            &[
                ("cgroup", 2),
                ("ipc", 2),
                ("mnt", 2),
                ("net", 2),
                ("pid", 2),
                ("user", 2),
                ("uts", 2),
            ]
        );
        for (name, ft, init_ino) in [
            ("cgroup", TaskFileType::NsCgroup, INIT_CGROUP_NS_INO),
            ("ipc", TaskFileType::NsIpc, INIT_IPC_NS_INO),
            ("mnt", TaskFileType::NsMnt, INIT_MNT_NS_INO),
            ("net", TaskFileType::NsNet, INIT_NET_NS_INO),
            ("pid", TaskFileType::NsPid, INIT_PID_NS_INO),
            ("user", TaskFileType::NsUser, INIT_USER_NS_INO),
            ("uts", TaskFileType::NsUts, INIT_UTS_NS_INO),
        ] {
            assert_eq!(parse_ns_entry(name), Some(ft));
            assert!(ft.is_ns_link());
            assert!(ft.is_symlink());
            assert_eq!(ft.ns_kind_name(), Some(name));
            assert_eq!(ft.init_ns_ino(), Some(init_ino));
            let derived = derived_ns_ino(init_ino, 0x1234);
            assert!(derived > INIT_MNT_NS_INO && derived <= 0xFFFF_FFFF);
        }
        assert!(!TaskFileType::Status.is_ns_link());
        assert_eq!(TaskFileType::Status.ns_kind_name(), None);
        assert_eq!(TaskFileType::Status.init_ns_ino(), None);
        assert_eq!(parse_ns_entry("nope"), None);
        assert_eq!("mnt".parse::<TaskFileType>(), Err(()));
        assert_eq!(format_ns_link("mnt", INIT_MNT_NS_INO), "mnt:[4026531841]");
        assert_eq!(
            format_ns_link("user", INIT_USER_NS_INO),
            "user:[4026531837]"
        );
        let d1 = derived_mnt_ns_ino(0x1234);
        let d2 = derived_mnt_ns_ino(0x1234);
        let d3 = derived_mnt_ns_ino(0x5678);
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert!(d1 > INIT_MNT_NS_INO && d1 <= 0xFFFF_FFFF);
        let u1 = derived_ns_ino(INIT_USER_NS_INO, 0x1234);
        let u2 = derived_ns_ino(INIT_USER_NS_INO, 0x1234);
        let m1 = derived_ns_ino(INIT_MNT_NS_INO, 0x1234);
        assert_eq!(u1, u2);
        assert_ne!(u1, m1);
        assert!(SysctlKind::EntropyAvail.is_read_only());
        assert!(SysctlKind::NetDev.is_read_only());
        assert!(sys_info::read_static_sysctl(SysctlKind::EntropyAvail).is_some());
        assert!(sys_info::read_static_sysctl(SysctlKind::NetDev).is_some());
        assert!(sys_info::read_static_sysctl(SysctlKind::BootId).is_none());
        assert_eq!(
            ProcSysChild::Sysctl(SysctlKind::BootId).segments(),
            &["sys", "kernel", "random", "boot_id"]
        );
        let id_bytes = format_boot_id_v4([0x12; 16]);
        assert_eq!(&id_bytes, b"12121212-1212-4212-9212-121212121212\n");
        let mut slice_buf = [0u8; 8];
        assert_eq!(task_fmt::copy_slice_at(&id_bytes, 35, &mut slice_buf), 2);
        assert_eq!(&slice_buf[..2], b"2\n");
        assert_eq!(
            task_fmt::copy_slice_at(&id_bytes, u64::MAX, &mut slice_buf),
            0
        );
        assert_eq!(
            format_meminfo(4, 2, 4096),
            b"MemTotal: 16 kB\nMemFree: 8 kB\n"
        );
        let st = format_proc_stat(&[[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]], 11, 12, 13, 14, 15);
        assert!(st.starts_with(b"cpu 1 2 3 4 5 6 7 8 9 10\ncpu0 1 2 3 4 5 6 7 8 9 10\n"));
        assert!(
            st.ends_with(b"ctxt 11\nbtime 12\nprocesses 13\nprocs_running 14\nprocs_blocked 15\n")
        );
    }

    #[test]
    fn proc_devices_and_mount_generation() {
        let devs = String::from_utf8(format_proc_devices()).unwrap();
        assert!(devs.starts_with("Character devices:\n"));
        assert!(devs.contains("136 pts\n"));
        assert!(devs.contains("254 rtc\n"));
        assert!(devs.contains("Block devices:\n"));
        assert!(devs.contains("253 virtblk\n"));

        let g = MountGeneration::new();
        let cursor = AtomicU64::new(g.current());
        assert_eq!(g.current(), 0);
        assert_eq!(g.has_changed(0), None);
        assert_eq!(g.poll_pri(&cursor), None);
        assert_eq!(g.bump(), 1);
        assert_eq!(g.has_changed(0), Some(1));
        assert_eq!(g.poll_pri(&cursor), Some(1));
        assert_eq!(g.poll_pri(&cursor), None);
        assert_eq!(g.bump(), 2);
        assert_eq!(g.bump(), 3);
        assert_eq!(g.poll_pri(&cursor), Some(3));
        assert_eq!(g.poll_pri(&cursor), None);
        assert_eq!(next_mount_gen(u64::MAX), u64::MAX);
        assert!(!mount_gen_changed(5, 5));
        assert!(!mount_gen_changed(4, 5));
        assert!(mount_gen_changed(6, 5));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_mount_generation_concurrent_bump_and_poll() {
        loom::model(|| {
            let mgen = Arc::new(MountGeneration::new());
            let cursor = Arc::new(AtomicU64::new(0));

            let g1 = Arc::clone(&mgen);
            let t1 = thread::spawn(move || g1.bump());

            let g2 = Arc::clone(&mgen);
            let c2 = Arc::clone(&cursor);
            let t2 = thread::spawn(move || g2.poll_pri(&c2));

            let g3 = Arc::clone(&mgen);
            let c3 = Arc::clone(&cursor);
            let t3 = thread::spawn(move || g3.poll_pri(&c3));

            let bumped = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            let r3 = t3.join().unwrap();

            assert_eq!(bumped, 1);
            let hits = usize::from(r2.is_some()) + usize::from(r3.is_some());
            assert!(hits <= 1, "at most one poller may claim generation 1");
            if hits == 0 {
                assert_eq!(mgen.poll_pri(&cursor), Some(1));
            } else {
                assert_eq!(mgen.poll_pri(&cursor), None);
            }
        });
    }

    #[test]
    fn format_u32_stack_matches_decimal_boundaries() {
        let mut buf = [0u8; 10];
        assert_eq!(format_u32_stack(0, &mut buf), "0");
        assert_eq!(format_u32_stack(1, &mut buf), "1");
        assert_eq!(format_u32_stack(42, &mut buf), "42");
        assert_eq!(format_u32_stack(u32::MAX, &mut buf), "4294967295");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_proc_fmt_id_map_into_exact_len() {
        let ins: u32 = kani::any();
        let outs: u32 = kani::any();
        let cnt: u32 = kani::any();
        let some_entry: bool = kani::any();
        let mut buf = [0u8; 33];
        let n = format_id_map_into(
            if some_entry {
                Some((ins, outs, cnt))
            } else {
                None
            },
            &mut buf,
        );
        assert_eq!(n, 33);
        assert_eq!(buf[10], b' ');
        assert_eq!(buf[21], b' ');
        assert_eq!(buf[32], b'\n');
    }

    #[kani::proof]
    fn kani_mount_escape_never_emits_delimiters_or_controls() {
        let b: u8 = kani::any();
        if needs_mount_escape(b) {
            let esc = encode_octal_escape(b);
            assert_eq!(esc[0], b'\\');
            assert!(esc[1] >= b'0' && esc[1] <= b'3');
            assert!(esc[2] >= b'0' && esc[2] <= b'7');
            assert!(esc[3] >= b'0' && esc[3] <= b'7');
        } else {
            assert!(b > 0x20 && b < 0x7f && b != b'\\');
        }
    }

    #[kani::proof]
    fn kani_kvm_nested_param_exact() {
        let enabled: bool = kani::any();
        let s = format_kvm_nested_param(enabled);
        assert!(s == "Y\n" || s == "N\n");
        assert_eq!(s.as_bytes()[0] == b'Y', enabled);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_modprobe_rejects_control_bytes_and_relative() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let bytes = [b0, b1, b2];
        if let Ok(out) = validate_modprobe_bytes(&bytes) {
            assert!(out.is_empty() || out[0] == b'/');
            assert!(out.len() <= MAX_MODPROBE_PATH_LEN);
            assert!(out.iter().all(|&b| b >= 0x20 && b != 0x7f));
        }
    }

    #[kani::proof]
    fn kani_mount_gen_monotonic_and_strict() {
        let cur: u64 = kani::any();
        let seen: u64 = kani::any();
        let next = next_mount_gen(cur);
        assert!(next >= cur);
        if cur < u64::MAX {
            assert_eq!(next, cur + 1);
            assert!(mount_gen_changed(next, cur));
        } else {
            assert_eq!(next, u64::MAX);
        }
        assert_eq!(mount_gen_changed(cur, seen), cur > seen);
    }

    #[kani::proof]
    #[kani::unwind(38)]
    fn kani_boot_id_v4_rfc4122_format() {
        let bytes: [u8; 16] = kani::any();
        let out = format_boot_id_v4(bytes);
        assert_eq!(out[8], b'-');
        assert_eq!(out[13], b'-');
        assert_eq!(out[18], b'-');
        assert_eq!(out[23], b'-');
        assert_eq!(out[14], b'4');
        assert!(matches!(out[19], b'8' | b'9' | b'a' | b'b'));
        assert_eq!(out[36], b'\n');
        for (i, &b) in out[..36].iter().enumerate() {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                assert_eq!(b, b'-');
            } else {
                assert!(b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            }
        }
    }

    #[kani::proof]
    fn kani_copy_slice_at_bounded() {
        let data: [u8; 8] = kani::any();
        let offset: u64 = kani::any();
        let mut buf = [0u8; 4];
        let n = task_fmt::copy_slice_at(&data, offset, &mut buf);
        assert!(n <= buf.len());
        if offset >= data.len() as u64 {
            assert_eq!(n, 0);
        } else {
            let off = offset as usize;
            let expected = (data.len() - off).min(buf.len());
            assert_eq!(n, expected);
            for i in 0..buf.len() {
                if i < n {
                    assert_eq!(buf[i], data[off + i]);
                }
            }
        }
    }
}
