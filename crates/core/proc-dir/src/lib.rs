//! Pure-safe `/proc` root directory entry classification and constants.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Default POSIX permission mode for `/proc` root (`0o555`).
pub const PROC_ROOT_MODE: u16 = 0o555;

/// Static non-PID entries exposed under `/proc/`.
pub const PROC_STATIC_ENTRIES: &[&str] = &[
    "self",
    "thread-self",
    "stat",
    "swaps",
    "meminfo",
    "cmdline",
    "cpuinfo",
    "uptime",
    "loadavg",
    "filesystems",
    "net",
    "devices",
    "mounts",
    "sys",
    "kmsg",
    "kdebug",
    "kallsyms",
    "elysia_trace",
    "elysia_perf",
    "elysia_wire",
    "driver",
];

/// Fixed non-PID `/proc/` entries paired with `is_directory` (`true` for directories).
pub const PROC_STATIC_FIXED_ENTRIES: &[(&str, bool)] = &[
    ("stat", false),
    ("swaps", false),
    ("meminfo", false),
    ("cmdline", false),
    ("cpuinfo", false),
    ("uptime", false),
    ("loadavg", false),
    ("filesystems", false),
    ("net", true),
    ("devices", false),
    ("mounts", false),
    ("sys", true),
    ("kmsg", false),
    ("kdebug", false),
    ("kallsyms", false),
    ("elysia_trace", false),
    ("elysia_perf", false),
    ("elysia_wire", false),
    ("driver", true),
];

/// Classified `/proc/<name>` root lookup target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcRootEntry {
    /// `/proc/self` symlink/directory.
    Self_,
    /// `/proc/thread-self`.
    ThreadSelf,
    /// `/proc/stat`.
    Stat,
    /// `/proc/swaps`.
    Swaps,
    /// `/proc/meminfo`.
    Meminfo,
    /// `/proc/cmdline`.
    Cmdline,
    /// `/proc/cpuinfo`.
    Cpuinfo,
    /// `/proc/uptime`.
    Uptime,
    /// `/proc/loadavg`.
    Loadavg,
    /// `/proc/filesystems`.
    Filesystems,
    /// `/proc/net`.
    Net,
    /// `/proc/devices`.
    Devices,
    /// `/proc/mounts`.
    Mounts,
    /// `/proc/sys`.
    Sys,
    /// `/proc/kmsg`.
    Kmsg,
    /// `/proc/kdebug`.
    Kdebug,
    /// `/proc/kallsyms`.
    Kallsyms,
    /// `/proc/elysia_trace`.
    ElysiaTrace,
    /// `/proc/elysia_perf`.
    ElysiaPerf,
    /// `/proc/elysia_wire`.
    ElysiaWire,
    /// `/proc/driver`.
    Driver,
    /// Numeric PID directory (`/proc/<pid>`).
    Pid(i32),
}

/// Classifies a `/proc` root lookup `name` into a [`ProcRootEntry`].
/// Returns `None` if `name` is neither a known static entry nor a valid `i32` PID.
#[must_use]
pub fn parse_proc_root_entry(name: &str) -> Option<ProcRootEntry> {
    parse_proc_root_entry_bytes(name.as_bytes())
}

/// Maximum byte length of a formatted non-negative `i32` decimal PID (`"2147483647"`).
pub const MAX_PID_DECIMAL_LEN: usize = 10;

/// Byte-slice variant of [`parse_proc_root_entry`].
///
/// Dispatches ASCII-digit PIDs immediately before checking static names and
/// groups static entries by length to minimize comparisons on hot lookups.
#[must_use]
pub fn parse_proc_root_entry_bytes(name: &[u8]) -> Option<ProcRootEntry> {
    let first = *name.first()?;
    if first.is_ascii_digit() {
        return Some(ProcRootEntry::Pid(parse_ascii_pid(name)?));
    }
    Some(match name.len() {
        3 => {
            if name == b"sys" {
                ProcRootEntry::Sys
            } else if name == b"net" {
                ProcRootEntry::Net
            } else {
                return None;
            }
        }
        4 => {
            if name == b"self" {
                ProcRootEntry::Self_
            } else if name == b"stat" {
                ProcRootEntry::Stat
            } else if name == b"kmsg" {
                ProcRootEntry::Kmsg
            } else {
                return None;
            }
        }
        5 if name == b"swaps" => ProcRootEntry::Swaps,
        6 => {
            if name == b"kdebug" {
                ProcRootEntry::Kdebug
            } else if name == b"driver" {
                ProcRootEntry::Driver
            } else if name == b"mounts" {
                ProcRootEntry::Mounts
            } else if name == b"uptime" {
                ProcRootEntry::Uptime
            } else {
                return None;
            }
        }
        7 => {
            if name == b"meminfo" {
                ProcRootEntry::Meminfo
            } else if name == b"cmdline" {
                ProcRootEntry::Cmdline
            } else if name == b"cpuinfo" {
                ProcRootEntry::Cpuinfo
            } else if name == b"loadavg" {
                ProcRootEntry::Loadavg
            } else if name == b"devices" {
                ProcRootEntry::Devices
            } else {
                return None;
            }
        }
        8 if name == b"kallsyms" => ProcRootEntry::Kallsyms,
        11 => {
            if name == b"thread-self" {
                ProcRootEntry::ThreadSelf
            } else if name == b"elysia_perf" {
                ProcRootEntry::ElysiaPerf
            } else if name == b"elysia_wire" {
                ProcRootEntry::ElysiaWire
            } else if name == b"filesystems" {
                ProcRootEntry::Filesystems
            } else {
                return None;
            }
        }
        12 if name == b"elysia_trace" => ProcRootEntry::ElysiaTrace,
        _ => return None,
    })
}

/// Formats a non-negative `i32` PID in canonical ASCII decimal into `buf` with
/// zero heap allocation, returning the populated slice. Returns `None` if `pid < 0`.
#[must_use]
pub fn format_pid_decimal(pid: i32, buf: &mut [u8; 11]) -> Option<&[u8]> {
    if pid < 0 {
        return None;
    }
    let mut n = pid as u32;
    if n == 0 {
        buf[10] = b'0';
        return Some(&buf[10..11]);
    }
    let mut pos = buf.len();
    while n != 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    Some(&buf[pos..])
}

/// Formats `/proc/<pid>` into `buf` with zero heap allocation, returning `None` if `pid < 0`.
#[must_use]
pub fn format_proc_pid_path(pid: i32, buf: &mut [u8; 17]) -> Option<&[u8]> {
    let mut tmp = [0u8; 11];
    let digits = format_pid_decimal(pid, &mut tmp)?;
    let prefix = b"/proc/";
    let total = prefix.len() + digits.len();
    buf[..prefix.len()].copy_from_slice(prefix);
    buf[prefix.len()..total].copy_from_slice(digits);
    Some(&buf[..total])
}

fn parse_ascii_pid(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() || bytes.len() > MAX_PID_DECIMAL_LEN {
        return None;
    }
    if bytes.len() <= 9 {
        let mut acc: u32 = 0;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            acc = acc * 10 + u32::from(b - b'0');
        }
        return Some(acc as i32);
    }
    let mut acc: i32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_static_entry() {
        for &name in PROC_STATIC_ENTRIES {
            let entry = parse_proc_root_entry(name);
            assert!(entry.is_some(), "missing entry for {name}");
            assert!(!matches!(entry, Some(ProcRootEntry::Pid(_))));
        }
    }

    #[test]
    fn parses_numeric_pids() {
        assert_eq!(parse_proc_root_entry("1"), Some(ProcRootEntry::Pid(1)));
        assert_eq!(parse_proc_root_entry("420"), Some(ProcRootEntry::Pid(420)));
    }

    #[test]
    fn rejects_unknown_names() {
        assert_eq!(parse_proc_root_entry(""), None);
        assert_eq!(parse_proc_root_entry("nonexistent"), None);
        assert_eq!(parse_proc_root_entry("12abc"), None);
        assert_eq!(parse_proc_root_entry("9999999999999"), None);
    }

    #[test]
    fn root_mode_is_read_execute() {
        assert_eq!(PROC_ROOT_MODE, 0o555);
    }

    #[test]
    fn format_and_parse_pid_round_trip() {
        let mut buf = [0u8; 11];
        let mut path_buf = [0u8; 17];
        assert_eq!(format_pid_decimal(-1, &mut buf), None);
        assert_eq!(format_proc_pid_path(-5, &mut path_buf), None);
        for pid in [0i32, 1, 9, 10, 42, 420, 1337, 65535, 999_999_999, i32::MAX] {
            let formatted = format_pid_decimal(pid, &mut buf).unwrap();
            assert_eq!(
                parse_proc_root_entry_bytes(formatted),
                Some(ProcRootEntry::Pid(pid))
            );
            let path = format_proc_pid_path(pid, &mut path_buf).unwrap();
            assert!(path.starts_with(b"/proc/"));
            assert_eq!(&path[6..], formatted);
        }
        assert_eq!(parse_proc_root_entry("2147483648"), None);
    }

    #[test]
    fn parse_matches_reference_linear_match() {
        let samples: &[&[u8]] = &[
            b"",
            b"self",
            b"thread-self",
            b"stat",
            b"meminfo",
            b"cmdline",
            b"cpuinfo",
            b"uptime",
            b"loadavg",
            b"filesystems",
            b"net",
            b"devices",
            b"mounts",
            b"sys",
            b"kmsg",
            b"kdebug",
            b"kallsyms",
            b"elysia_trace",
            b"elysia_perf",
            b"elysia_wire",
            b"driver",
            b"0",
            b"1234",
            b"2147483647",
            b"2147483648",
            b"12abc",
            b"stats",
            b"cpuinfo",
            b"thread-selg",
        ];
        for &s in samples {
            let expected = match s {
                b"self" => Some(ProcRootEntry::Self_),
                b"thread-self" => Some(ProcRootEntry::ThreadSelf),
                b"stat" => Some(ProcRootEntry::Stat),
                b"swaps" => Some(ProcRootEntry::Swaps),
                b"meminfo" => Some(ProcRootEntry::Meminfo),
                b"cmdline" => Some(ProcRootEntry::Cmdline),
                b"cpuinfo" => Some(ProcRootEntry::Cpuinfo),
                b"uptime" => Some(ProcRootEntry::Uptime),
                b"loadavg" => Some(ProcRootEntry::Loadavg),
                b"filesystems" => Some(ProcRootEntry::Filesystems),
                b"net" => Some(ProcRootEntry::Net),
                b"devices" => Some(ProcRootEntry::Devices),
                b"mounts" => Some(ProcRootEntry::Mounts),
                b"sys" => Some(ProcRootEntry::Sys),
                b"kmsg" => Some(ProcRootEntry::Kmsg),
                b"kdebug" => Some(ProcRootEntry::Kdebug),
                b"kallsyms" => Some(ProcRootEntry::Kallsyms),
                b"elysia_trace" => Some(ProcRootEntry::ElysiaTrace),
                b"elysia_perf" => Some(ProcRootEntry::ElysiaPerf),
                b"elysia_wire" => Some(ProcRootEntry::ElysiaWire),
                b"driver" => Some(ProcRootEntry::Driver),
                other => {
                    if other.is_empty() || !other.iter().all(u8::is_ascii_digit) {
                        None
                    } else {
                        core::str::from_utf8(other)
                            .ok()
                            .and_then(|t| t.parse::<i32>().ok())
                            .map(ProcRootEntry::Pid)
                    }
                }
            };
            assert_eq!(parse_proc_root_entry_bytes(s), expected, "input={s:?}");
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_pid_round_trip_two_digits() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        if (b'0'..=b'9').contains(&b0) && (b'0'..=b'9').contains(&b1) {
            let buf = [b0, b1];
            let expected = i32::from(b0 - b'0') * 10 + i32::from(b1 - b'0');
            assert_eq!(
                parse_proc_root_entry_bytes(&buf),
                Some(ProcRootEntry::Pid(expected))
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_format_pid_decimal_round_trips() {
        let pid: i32 = kani::any();
        let mut buf = [0u8; 11];
        if pid < 0 {
            assert_eq!(format_pid_decimal(pid, &mut buf), None);
        } else if pid <= 999 {
            let bytes = format_pid_decimal(pid, &mut buf).unwrap();
            assert!(!bytes.is_empty() && bytes.len() <= 3);
            assert_eq!(parse_ascii_pid(bytes), Some(pid));
        }
    }

    #[kani::proof]
    fn kani_mounts_and_sys_entries_classify() {
        assert_eq!(
            parse_proc_root_entry_bytes(b"devices"),
            Some(ProcRootEntry::Devices)
        );
        assert_eq!(
            parse_proc_root_entry_bytes(b"mounts"),
            Some(ProcRootEntry::Mounts)
        );
        assert_eq!(
            parse_proc_root_entry_bytes(b"sys"),
            Some(ProcRootEntry::Sys)
        );
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let tri = [b0, b1, b2];
        let res = parse_proc_root_entry_bytes(&tri);
        if tri == *b"sys" {
            assert_eq!(res, Some(ProcRootEntry::Sys));
        } else if tri == *b"net" {
            assert_eq!(res, Some(ProcRootEntry::Net));
        } else if b0.is_ascii_digit() && b1.is_ascii_digit() && b2.is_ascii_digit() {
            assert!(matches!(res, Some(ProcRootEntry::Pid(_))));
        } else {
            assert_eq!(res, None);
        }
    }
}
