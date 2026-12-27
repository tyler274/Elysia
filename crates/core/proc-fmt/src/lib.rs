//! Pure-safe `/proc/<pid>/*` file-kind parsing, text formatting, and user
//! namespace `uid_map`/`gid_map`/`setgroups` validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::string::String;
use core::str::FromStr;

/// Supported `/proc/<pid>/<name>` entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskFileType {
    /// `/proc/<pid>/status`.
    Status,
    /// `/proc/<pid>/comm`.
    Comm,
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

    /// Returns whether this entry is exposed as a symbolic link.
    #[must_use]
    pub const fn is_symlink(self) -> bool {
        matches!(self, Self::Cwd | Self::Root | Self::Exe)
    }
}

impl FromStr for TaskFileType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "status" => Ok(Self::Status),
            "comm" => Ok(Self::Comm),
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
}
