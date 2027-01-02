//! Pure-safe formatters for `/proc/{cpuinfo,uptime,loadavg,net/dev,filesystems}`,
//! `/proc/sys/kernel/random/entropy_avail`, `/proc/<pid>/{comm,cmdline}`, and
//! CPU affinity mask clamping (`DAB-3449`, `M52.2`).

use alloc::{string::String, vec::Vec};
use core::fmt::Write as _;

/// Hard upper bound on CPU entries emitted in `/proc/cpuinfo`.
pub const MAX_PROC_CPUS: usize = 256;

/// Maximum Linux task `comm` length in bytes (excluding trailing NUL).
pub const MAX_COMM_BYTES: usize = 15;

/// Maximum byte length emitted by `/proc/<pid>/cmdline`.
pub const MAX_PROC_CMDLINE_BYTES: usize = 4_096;

/// Maximum entropy pool bit count reported by `entropy_avail`.
pub const MAX_ENTROPY_AVAIL_BITS: u32 = 4_096;

/// Masks `mask` so only bits `0..online_cpus` remain set (clamped to `mask.len() * 8`).
///
/// Guarantees `sched_getaffinity(2)` and `nproc` never advertise offline CPUs.
pub fn mask_online_cpu_bytes(mask: &mut [u8], online_cpus: usize) {
    let max_bits = mask.len().saturating_mul(8);
    let active = online_cpus.clamp(1, max_bits);
    for (byte_idx, slot) in mask.iter_mut().enumerate() {
        let base = byte_idx * 8;
        if base >= active {
            *slot = 0;
        } else if active - base < 8 {
            let valid = (1u8 << (active - base)) - 1;
            *slot &= valid;
        }
    }
}

/// Extracts the POSIX basename of `arg0` and truncates on a UTF-8 boundary to
/// at most [`MAX_COMM_BYTES`] (15) bytes for `/proc/<pid>/comm`.
#[must_use]
pub fn extract_comm_basename(arg0: &str) -> &str {
    let trimmed = arg0.trim_end_matches('/');
    let base = trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(arg0);
    let mut end = base.len().min(MAX_COMM_BYTES);
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    &base[..end]
}

/// Formats `/proc/cmdline` with a guaranteed single trailing newline.
#[must_use]
pub fn format_kernel_cmdline(raw: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len().saturating_add(1));
    out.extend_from_slice(raw.as_bytes());
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out
}

/// Encodes process argv as NUL-separated bytes for `/proc/<pid>/cmdline`,
/// bounded to [`MAX_PROC_CMDLINE_BYTES`].
#[must_use]
pub fn format_proc_cmdline(args: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for arg in args {
        let remain = MAX_PROC_CMDLINE_BYTES.saturating_sub(out.len());
        if remain == 0 {
            break;
        }
        let bytes = arg.as_bytes();
        let take = bytes.len().min(remain);
        out.extend_from_slice(&bytes[..take]);
        if out.len() < MAX_PROC_CMDLINE_BYTES {
            out.push(0);
        }
    }
    out
}

/// Formats `/proc/cpuinfo` with one block per online CPU (`1..=MAX_PROC_CPUS`).
#[must_use]
pub fn format_cpuinfo(cpu_count: usize, arch_label: &str, model_name: &str) -> Vec<u8> {
    let count = cpu_count.clamp(1, MAX_PROC_CPUS);
    let mut out = String::with_capacity(count.saturating_mul(160));
    for id in 0..count {
        let _ = writeln!(
            out,
            "processor\t: {id}\nvendor_id\t: Elysia\nmodel name\t: {model_name}\narch\t\t: {arch_label}\nsiblings\t: {count}\ncpu cores\t: {count}\n"
        );
    }
    out.into_bytes()
}

/// Formats `/proc/uptime` as `<up_secs>.<up_cs:02> <idle_secs>.<idle_cs:02>\n`.
#[must_use]
pub fn format_uptime(up_ns: u128, idle_ns: u128) -> Vec<u8> {
    let up_cs_total = up_ns / 10_000_000;
    let idle_cs_total = idle_ns / 10_000_000;
    let mut out = String::with_capacity(48);
    let _ = writeln!(
        out,
        "{}.{:02} {}.{:02}",
        up_cs_total / 100,
        up_cs_total % 100,
        idle_cs_total / 100,
        idle_cs_total % 100
    );
    out.into_bytes()
}

/// Formats `/proc/loadavg` (`1m 5m 15m runnable/total last_pid`).
#[must_use]
pub fn format_loadavg(runnable: usize, total_tasks: usize, last_pid: u32) -> Vec<u8> {
    let load_hundredths = (runnable as u64).saturating_mul(100);
    let whole = load_hundredths / 100;
    let frac = load_hundredths % 100;
    let mut out = String::with_capacity(64);
    let _ = writeln!(
        out,
        "{whole}.{frac:02} {whole}.{frac:02} {whole}.{frac:02} {runnable}/{total_tasks} {last_pid}"
    );
    out.into_bytes()
}

/// Per-interface counters rendered in `/proc/net/dev`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetDevRow<'a> {
    /// Interface name (e.g. `"lo"`, `"eth0"`).
    pub name: &'a str,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Receive errors.
    pub rx_errs: u64,
    /// Dropped received packets.
    pub rx_drop: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Transmit errors.
    pub tx_errs: u64,
    /// Dropped transmitted packets.
    pub tx_drop: u64,
}

/// Formats `/proc/net/dev` header and interface counter rows.
#[must_use]
pub fn format_net_dev(rows: &[NetDevRow<'_>]) -> Vec<u8> {
    let mut out = String::from(
        "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:>6}: {:>7} {:>7} {:>4} {:>4} {:>4} {:>5} {:>10} {:>9} {:>8} {:>7} {:>4} {:>4} {:>4} {:>5} {:>7} {:>10}",
            r.name,
            r.rx_bytes,
            r.rx_packets,
            r.rx_errs,
            r.rx_drop,
            0,
            0,
            0,
            0,
            r.tx_bytes,
            r.tx_packets,
            r.tx_errs,
            r.tx_drop,
            0,
            0,
            0,
            0
        );
    }
    out.into_bytes()
}

/// Canonical `(fstype, is_nodev)` list emitted by `/proc/filesystems`.
pub const DEFAULT_PROC_FILESYSTEMS: &[(&str, bool)] = &[
    ("sysfs", true),
    ("proc", true),
    ("devtmpfs", true),
    ("devpts", true),
    ("tmpfs", true),
    ("ramfs", true),
    ("cgroup2", true),
    ("ext4", false),
    ("vfat", false),
    ("squashfs", false),
    ("zfs", false),
    ("bcachefs", false),
    ("xfs", false),
    ("f2fs", false),
];

/// Formats `/proc/filesystems` from `(name, nodev)` pairs.
#[must_use]
pub fn format_proc_filesystems(entries: &[(&str, bool)]) -> Vec<u8> {
    let mut out = String::with_capacity(entries.len().saturating_mul(18));
    for &(name, nodev) in entries {
        if nodev {
            out.push_str("nodev\t");
        } else {
            out.push('\t');
        }
        out.push_str(name);
        out.push('\n');
    }
    out.into_bytes()
}

/// Formats `/proc/sys/kernel/random/entropy_avail` clamped to [`MAX_ENTROPY_AVAIL_BITS`].
#[must_use]
pub fn format_entropy_avail(bits: u32) -> Vec<u8> {
    let clamped = bits.min(MAX_ENTROPY_AVAIL_BITS);
    let mut out = String::with_capacity(8);
    let _ = writeln!(out, "{clamped}");
    out.into_bytes()
}

/// Default architecture label for `/proc/cpuinfo`.
#[must_use]
pub const fn default_cpuinfo_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else {
        "x86_64"
    }
}

/// Formats `/proc/cpuinfo` using the compile-time target architecture label.
#[must_use]
pub fn format_default_cpuinfo(cpu_count: usize) -> Vec<u8> {
    format_cpuinfo(cpu_count, default_cpuinfo_arch(), "Elysia Virtual CPU")
}

/// Returns formatted bytes for static read-only [`crate::SysctlKind`] nodes.
#[must_use]
pub fn read_static_sysctl(kind: crate::SysctlKind) -> Option<Vec<u8>> {
    match kind {
        crate::SysctlKind::EntropyAvail => Some(format_entropy_avail(256)),
        crate::SysctlKind::NetDev => Some(format_net_dev(&[NetDevRow {
            name: "lo",
            ..NetDevRow::default()
        }])),
        _ => None,
    }
}

/// Formats `/proc/loadavg` directly from task state tag bytes (`b'R'`, `b'S'`, ...).
#[must_use]
pub fn format_loadavg_from_states(codes: &[u8], last_pid: u32) -> Vec<u8> {
    let (runnable, _) = crate::task_fmt::count_proc_stat_states(codes.iter().copied());
    format_loadavg(runnable, codes.len(), last_pid)
}

/// Formats `/proc/proc_stat` directly from task state tag bytes (`b'R'`, `b'S'`, ...).
#[must_use]
pub fn format_proc_stat_from_states(
    cpu_rows: &[[usize; 10]],
    ctxt: usize,
    btime: u64,
    forks: usize,
    codes: &[u8],
) -> Vec<u8> {
    let (running, blocked) = crate::task_fmt::count_proc_stat_states(codes.iter().copied());
    crate::format_proc_stat(cpu_rows, ctxt, btime, forks, running, blocked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_online_cpu_bytes_clamps_to_count() {
        let mut m = [0xffu8; 32];
        mask_online_cpu_bytes(&mut m, 8);
        assert_eq!(m[0], 0xff);
        assert!(m[1..].iter().all(|&b| b == 0));

        let mut m2 = [0xffu8; 4];
        mask_online_cpu_bytes(&mut m2, 5);
        assert_eq!(m2, [0x1f, 0, 0, 0]);

        let mut m3 = [0xffu8; 4];
        mask_online_cpu_bytes(&mut m3, 0);
        assert_eq!(m3, [0x01, 0, 0, 0]);
    }

    #[test]
    fn comm_basename_and_cmdline_format() {
        assert_eq!(
            extract_comm_basename("/nix/store/abc-openssh/bin/sshd-session"),
            "sshd-session"
        );
        assert_eq!(
            extract_comm_basename("/usr/bin/a-very-long-binary-name-exceeding-fifteen"),
            "a-very-long-bin"
        );
        assert_eq!(extract_comm_basename("init"), "init");
        assert_eq!(extract_comm_basename("/"), "/");
        assert_eq!(extract_comm_basename("/usr/bin/sh/"), "sh");
        assert!(extract_comm_basename("éééééééééé").len() <= MAX_COMM_BYTES);
        assert_eq!(
            format_proc_cmdline(&["/bin/sh", "-c", "ls"]),
            b"/bin/sh\0-c\0ls\0"
        );
        assert_eq!(format_kernel_cmdline("console=ttyS0"), b"console=ttyS0\n");
        assert_eq!(format_kernel_cmdline("console=ttyS0\n"), b"console=ttyS0\n");
        assert_eq!(format_kernel_cmdline(""), b"\n");
        assert_eq!(format_proc_cmdline(&[]), b"");
        let long = "a".repeat(MAX_PROC_CMDLINE_BYTES + 128);
        assert_eq!(
            format_proc_cmdline(&[long.as_str()]).len(),
            MAX_PROC_CMDLINE_BYTES
        );
    }

    #[test]
    fn sys_info_formatters_emit_expected_lines() {
        let cpu = String::from_utf8(format_cpuinfo(2, "x86_64", "Elysia Virtual CPU")).unwrap();
        assert!(cpu.contains("processor\t: 0\n"));
        assert!(cpu.contains("processor\t: 1\n"));
        assert!(!cpu.contains("processor\t: 2\n"));

        let up = String::from_utf8(format_uptime(12_340_000_000, 56_780_000_000)).unwrap();
        assert_eq!(up, "12.34 56.78\n");

        let la = String::from_utf8(format_loadavg(2, 10, 42)).unwrap();
        assert_eq!(la, "2.00 2.00 2.00 2/10 42\n");

        let nd = String::from_utf8(format_net_dev(&[NetDevRow {
            name: "lo",
            rx_bytes: 128,
            tx_bytes: 128,
            ..NetDevRow::default()
        }]))
        .unwrap();
        assert!(nd.contains("Inter-|") && nd.contains("lo:"));

        let fs = String::from_utf8(format_proc_filesystems(DEFAULT_PROC_FILESYSTEMS)).unwrap();
        assert!(fs.contains("nodev\tproc\n") && fs.contains("\text4\n"));

        assert_eq!(format_entropy_avail(256), b"256\n");
        assert_eq!(format_entropy_avail(999_999), b"4096\n");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_mask_online_cpu_bytes_zeroes_offline() {
        let mut mask: [u8; 4] = kani::any();
        let online: usize = kani::any();
        let before = mask;
        mask_online_cpu_bytes(&mut mask, online);
        let active = online.clamp(1, 32);
        for i in 0..4usize {
            if i * 8 >= active {
                assert_eq!(mask[i], 0);
            } else {
                assert_eq!(mask[i] & !before[i], 0);
            }
        }
    }

    #[kani::proof]
    fn kani_entropy_avail_bounded() {
        let bits: u32 = kani::any();
        let out = format_entropy_avail(bits);
        assert!(out.len() >= 2 && out.len() <= 5);
        assert_eq!(out[out.len() - 1], b'\n');
    }
}
