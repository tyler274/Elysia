//! Pure-safe `/proc/<pid>/*` formatting, VMA summary, userns map transition,
//! and kdebug filtering helpers extracted from the kernel procfs facade.

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write as _;

use super::{ProcMapError, TaskFileType, format_id_map, parse_id_map, parse_setgroups};

/// Five Linux capability bitmask words rendered in `/proc/<pid>/status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapMasks {
    /// Inheritable capabilities (`CapInh`).
    pub inheritable: u64,
    /// Permitted capabilities (`CapPrm`).
    pub permitted: u64,
    /// Effective capabilities (`CapEff`).
    pub effective: u64,
    /// Bounding set (`CapBnd`).
    pub bounding: u64,
    /// Ambient capabilities (`CapAmb`).
    pub ambient: u64,
}

/// Appends the `CapInh`..`CapAmb` lines to `/proc/<pid>/status` text.
pub fn push_cap_mask_lines(out: &mut String, caps: CapMasks) {
    let _ = writeln!(
        out,
        "CapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}",
        caps.inheritable, caps.permitted, caps.effective, caps.bounding, caps.ambient
    );
}

/// Single VMA region metadata scanned for `/proc/<pid>/stat` fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmaSpan<'a> {
    /// Inclusive start virtual address.
    pub start: usize,
    /// Exclusive end virtual address.
    pub end: usize,
    /// Area size in bytes.
    pub size: usize,
    /// Executable mapping bit.
    pub execute: bool,
    /// Writable mapping bit.
    pub write: bool,
    /// Human-readable VMA label.
    pub name: &'a str,
}

/// Aggregated virtual-memory bounds rendered in `/proc/<pid>/stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmaScanSummary {
    /// Total mapped bytes (`vsize`).
    pub vsize: usize,
    /// Lowest executable start address.
    pub startcode: usize,
    /// Highest executable end address.
    pub endcode: usize,
    /// Stack mapping start address.
    pub startstack: usize,
    /// Lowest writable file-backed start address.
    pub start_data: usize,
    /// Highest writable file-backed end address.
    pub end_data: usize,
}

/// Computes `/proc/<pid>/stat` virtual-memory bounds over an iterator of VMAs.
#[must_use]
pub fn summarize_vmas<'a>(vmas: impl IntoIterator<Item = VmaSpan<'a>>) -> VmaScanSummary {
    let mut s = VmaScanSummary::default();
    for v in vmas {
        s.vsize = s.vsize.saturating_add(v.size);
        if v.name == "[stack]" {
            s.startstack = v.start;
        } else if v.execute {
            if s.startcode == 0 || v.start < s.startcode {
                s.startcode = v.start;
            }
            if v.end > s.endcode {
                s.endcode = v.end;
            }
        } else if v.write && !v.name.starts_with('[') {
            if s.start_data == 0 || v.start < s.start_data {
                s.start_data = v.start;
            }
            if v.end > s.end_data {
                s.end_data = v.end;
            }
        }
    }
    s
}

/// Inputs required to format a single `/proc/<pid>/stat` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskStatRow<'a> {
    /// Thread-group ID.
    pub tgid: u32,
    /// Command name (`comm`).
    pub comm: &'a str,
    /// Single-character state text.
    pub state: &'a str,
    /// Session ID.
    pub sid: u32,
    /// User CPU time ticks.
    pub utime: usize,
    /// System CPU time ticks.
    pub stime: usize,
    /// Scheduling priority.
    pub priority: i8,
    /// Number of threads in the group.
    pub num_threads: usize,
    /// Aggregated VMA bounds.
    pub vm: VmaScanSummary,
    /// Last CPU executed on.
    pub last_cpu: usize,
    /// Initial `brk` address.
    pub start_brk: usize,
}

/// Formats one `/proc/<pid>/stat` record.
#[must_use]
pub fn format_proc_task_stat(r: &TaskStatRow<'_>) -> String {
    format!(
        "{} ({}) {} 0 0 {} 0 0 0 0 0 0 0 {} {} 0 0 {} 0 {} 0 0 {} 0 0 {} {} {} 0 0 0 0 0 0 0 0 0 0 {} 0 0 0 0 0 {} {} {} 0 0 0 0 0 \n",
        r.tgid,
        r.comm,
        r.state,
        r.sid,
        r.utime,
        r.stime,
        r.priority,
        r.num_threads,
        r.vm.vsize,
        r.vm.startcode,
        r.vm.endcode,
        r.vm.startstack,
        r.last_cpu,
        r.vm.start_data,
        r.vm.end_data,
        r.start_brk,
    )
}

/// Snapshot of a user namespace's mutable `setgroups` / `uid_map` / `gid_map` state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsernsMapState {
    /// Whether `setgroups` has been locked to `deny`.
    pub setgroups_deny: bool,
    /// Optional single-entry `(inside, outside, count)` UID map.
    pub uid_map: Option<(u32, u32, u32)>,
    /// Optional single-entry `(inside, outside, count)` GID map.
    pub gid_map: Option<(u32, u32, u32)>,
}

/// Caller identity/capability context authorizing a user-namespace map write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsernsCallerCreds {
    /// Caller effective UID.
    pub euid: u32,
    /// Caller effective GID.
    pub egid: u32,
    /// Caller holds `CAP_SETUID`.
    pub has_cap_setuid: bool,
    /// Caller holds `CAP_SETGID`.
    pub has_cap_setgid: bool,
}

/// Formats `/proc/<pid>/setgroups`, `/proc/<pid>/uid_map`, or `/proc/<pid>/gid_map`.
#[must_use]
pub fn format_userns_file(kind: TaskFileType, st: UsernsMapState) -> Option<String> {
    match kind {
        TaskFileType::Setgroups => Some(String::from(if st.setgroups_deny {
            "deny\n"
        } else {
            "allow\n"
        })),
        TaskFileType::UidMap => Some(format_id_map(st.uid_map)),
        TaskFileType::GidMap => Some(format_id_map(st.gid_map)),
        _ => None,
    }
}

/// Validates and applies a write to `/proc/<pid>/{setgroups,uid_map,gid_map}`.
pub fn apply_userns_write(
    kind: TaskFileType,
    st: &mut UsernsMapState,
    creds: UsernsCallerCreds,
    buf: &[u8],
) -> Result<usize, ProcMapError> {
    let text = core::str::from_utf8(buf).map_err(|_| ProcMapError::InvalidValue)?;
    match kind {
        TaskFileType::Setgroups => {
            let deny = parse_setgroups(text)?;
            if deny {
                if st.gid_map.is_some() {
                    return Err(ProcMapError::NotPermitted);
                }
                st.setgroups_deny = true;
            } else if st.setgroups_deny {
                return Err(ProcMapError::NotPermitted);
            }
            Ok(buf.len())
        }
        TaskFileType::UidMap => {
            let entry = parse_id_map(text)?;
            if st.uid_map.is_some() {
                return Err(ProcMapError::NotPermitted);
            }
            if !creds.has_cap_setuid && (entry.count != 1 || entry.outside != creds.euid) {
                return Err(ProcMapError::NotPermitted);
            }
            st.uid_map = Some((entry.inside, entry.outside, entry.count));
            Ok(buf.len())
        }
        TaskFileType::GidMap => {
            let entry = parse_id_map(text)?;
            if st.gid_map.is_some() {
                return Err(ProcMapError::NotPermitted);
            }
            if !creds.has_cap_setgid
                && (!st.setgroups_deny || entry.count != 1 || entry.outside != creds.egid)
            {
                return Err(ProcMapError::NotPermitted);
            }
            st.gid_map = Some((entry.inside, entry.outside, entry.count));
            Ok(buf.len())
        }
        _ => Err(ProcMapError::NotPermitted),
    }
}

/// Copies up to `buf.len()` bytes starting at `offset` from `bytes`.
#[must_use]
pub fn copy_slice_at(bytes: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    let off = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = usize::min(bytes.len().saturating_sub(off), buf.len());
    if end == 0 {
        return 0;
    }
    buf[..end].copy_from_slice(&bytes[off..off + end]);
    end
}

/// Formats `/proc/<pid>/status` including all five capability mask lines.
#[must_use]
pub fn format_proc_status_full(
    name: &str,
    state: &str,
    tgid: u32,
    fd_size: usize,
    tid: u32,
    threads: usize,
    caps: CapMasks,
) -> String {
    let mut s = super::format_status(name, state, tgid, fd_size, tid, threads);
    push_cap_mask_lines(&mut s, caps);
    s
}

/// Formats an iterator of [`super::MapsVmaRow`] entries into `/proc/<pid>/maps` text.
#[must_use]
pub fn format_proc_maps<'a>(rows: impl IntoIterator<Item = super::MapsVmaRow<'a>>) -> String {
    let mut output = String::new();
    for row in rows {
        super::push_maps_line(&mut output, &row);
    }
    output
}

/// Counts `(running, blocked)` tasks from `/proc/stat` state characters.
#[must_use]
pub fn count_proc_stat_states(codes: impl IntoIterator<Item = u8>) -> (usize, usize) {
    let (mut running, mut blocked) = (0usize, 0usize);
    for c in codes {
        match c {
            b'R' => running += 1,
            b'S' | b'T' | b'P' => blocked += 1,
            _ => {}
        }
    }
    (running, blocked)
}

/// Returns `true` when reading `kind` requires ptrace/VM read authorization.
#[must_use]
pub const fn task_file_requires_ptrace(kind: TaskFileType) -> bool {
    matches!(
        kind,
        TaskFileType::Maps | TaskFileType::Exe | TaskFileType::Cwd | TaskFileType::Root
    )
}

/// Returns `true` when `kind` allows `truncate(0)`.
#[must_use]
pub const fn task_file_truncatable(kind: TaskFileType) -> bool {
    matches!(
        kind,
        TaskFileType::Setgroups
            | TaskFileType::UidMap
            | TaskFileType::GidMap
            | TaskFileType::OomScoreAdj
    )
}

/// Formats `(name, kind, addr)` tuples into `/proc/kallsyms` lines after applying `scrub`.
#[must_use]
pub fn format_kallsyms(syms: &[(&str, char, u64)], scrub: impl Fn(u64) -> u64) -> Vec<u8> {
    let mut out = String::new();
    for &(name, kind, addr) in syms {
        let masked = scrub(addr);
        let _ = writeln!(out, "{masked:016x} {kind} {name}");
    }
    out.into_bytes()
}

/// Filters a partition health report to lines matching `part[<partition_id>] `.
#[must_use]
pub fn filter_kdebug_partition(full_parts: &str, partition_id: u32) -> Vec<u8> {
    let prefix = format!("part[{partition_id}] ");
    let mut scoped = String::new();
    for line in full_parts.lines() {
        if line.trim_start().starts_with(&prefix) {
            let _ = writeln!(scoped, "{line}");
        }
    }
    scoped.into_bytes()
}

/// Appends a formatted `kmsg:` statistics summary line.
pub fn push_kmsg_stats_line(
    out: &mut String,
    capacity: usize,
    written: usize,
    buffered: usize,
    dropped: usize,
) {
    let _ = writeln!(
        out,
        "kmsg: capacity={capacity} written={written} buffered={buffered} dropped={dropped}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vma_summary_and_stat_format() {
        let vm = summarize_vmas([
            VmaSpan {
                start: 0x4000,
                end: 0x6000,
                size: 0x2000,
                execute: true,
                write: false,
                name: "/bin/sh",
            },
            VmaSpan {
                start: 0x8000,
                end: 0x9000,
                size: 0x1000,
                execute: false,
                write: true,
                name: "/bin/sh",
            },
            VmaSpan {
                start: 0x7000_0000,
                end: 0x7000_2000,
                size: 0x2000,
                execute: false,
                write: true,
                name: "[stack]",
            },
        ]);
        assert_eq!(vm.vsize, 0x5000);
        assert_eq!(vm.startcode, 0x4000);
        assert_eq!(vm.endcode, 0x6000);
        assert_eq!(vm.start_data, 0x8000);
        assert_eq!(vm.end_data, 0x9000);
        assert_eq!(vm.startstack, 0x7000_0000);

        let line = format_proc_task_stat(&TaskStatRow {
            tgid: 42,
            comm: "sh",
            state: "R",
            sid: 42,
            utime: 1,
            stime: 2,
            priority: 20,
            num_threads: 1,
            vm,
            last_cpu: 3,
            start_brk: 0xa000,
        });
        assert!(line.starts_with("42 (sh) R 0 0 42 "));
        assert!(line.ends_with("0 \n"));
        let fields: Vec<&str> = line
            .trim_end_matches('\n')
            .trim_end_matches(' ')
            .split(' ')
            .collect();
        assert_eq!(fields.len(), 52);
        assert_eq!(fields[0], "42");
        assert_eq!(fields[1], "(sh)");
        assert_eq!(fields[2], "R");
        assert_eq!(fields[3], "0");
        assert_eq!(fields[4], "0");
        assert_eq!(fields[5], "42");
        assert_eq!(fields[13], "1");
        assert_eq!(fields[14], "2");
        assert_eq!(fields[17], "20");
        assert_eq!(fields[19], "1");
        assert_eq!(fields[22], "20480");
        assert_eq!(fields[25], "16384");
        assert_eq!(fields[26], "24576");
        assert_eq!(fields[27], "1879048192");
        assert_eq!(fields[38], "3");
        assert_eq!(fields[44], "32768");
        assert_eq!(fields[45], "36864");
        assert_eq!(fields[46], "40960");
        assert_eq!(fields[51], "0");

        let mut caps = String::new();
        push_cap_mask_lines(
            &mut caps,
            CapMasks {
                effective: 0xff,
                ..CapMasks::default()
            },
        );
        assert!(caps.contains("CapEff:\t00000000000000ff\n"));
    }

    #[test]
    fn userns_transitions_and_slice_helpers() {
        let mut st = UsernsMapState::default();
        let unpriv = UsernsCallerCreds {
            euid: 1000,
            egid: 1000,
            has_cap_setuid: false,
            has_cap_setgid: false,
        };
        assert_eq!(
            apply_userns_write(TaskFileType::GidMap, &mut st, unpriv, b"0 1000 1\n"),
            Err(ProcMapError::NotPermitted)
        );
        assert_eq!(
            apply_userns_write(TaskFileType::Setgroups, &mut st, unpriv, b"deny\n"),
            Ok(5)
        );
        assert_eq!(
            apply_userns_write(TaskFileType::Setgroups, &mut st, unpriv, b"allow\n"),
            Err(ProcMapError::NotPermitted)
        );
        assert_eq!(
            apply_userns_write(TaskFileType::GidMap, &mut st, unpriv, b"0 1000 1\n"),
            Ok(9)
        );
        assert_eq!(
            apply_userns_write(TaskFileType::UidMap, &mut st, unpriv, b"0 1001 1\n"),
            Err(ProcMapError::NotPermitted)
        );
        assert_eq!(
            apply_userns_write(TaskFileType::UidMap, &mut st, unpriv, b"0 1000 1\n"),
            Ok(9)
        );
        assert_eq!(
            format_userns_file(TaskFileType::Setgroups, st).as_deref(),
            Some("deny\n")
        );
        assert_eq!(
            format_userns_file(TaskFileType::UidMap, st),
            Some(format_id_map(Some((0, 1000, 1))))
        );

        let mut buf = [0u8; 4];
        assert_eq!(copy_slice_at(b"abcdef", 2, &mut buf), 4);
        assert_eq!(&buf, b"cdef");
        assert_eq!(copy_slice_at(b"abcdef", 10, &mut buf), 0);

        let filtered = filter_kdebug_partition("  part[2] ok\n  part[3] skip\n", 2);
        assert_eq!(filtered, b"  part[2] ok\n");
        let mut ks = String::new();
        push_kmsg_stats_line(&mut ks, 1024, 5, 3, 1);
        assert_eq!(ks, "kmsg: capacity=1024 written=5 buffered=3 dropped=1\n");

        let syms = format_kallsyms(&[("kmain", 'T', 0xffff_8000)], |_| 0);
        assert_eq!(syms, b"0000000000000000 T kmain\n");
        assert!(task_file_truncatable(TaskFileType::OomScoreAdj));
        assert!(!task_file_truncatable(TaskFileType::Mountinfo));
        assert!(task_file_requires_ptrace(TaskFileType::Maps));
        assert!(!task_file_requires_ptrace(TaskFileType::Status));
        assert_eq!(count_proc_stat_states(*b"RRSZTP"), (2, 3));
        let maps = format_proc_maps([super::super::MapsVmaRow {
            start: 0x1000,
            end: 0x2000,
            read: true,
            write: false,
            execute: true,
            shared: false,
            file_offset: 0,
            name: "[text]",
        }]);
        assert!(maps.contains("1000-2000 r-xp"));
        let full = format_proc_status_full("init", "S", 1, 8, 1, 1, CapMasks::default());
        assert!(full.contains("Name:\tinit\n") && full.contains("CapAmb:\t0000000000000000\n"));
    }

    #[test]
    fn fault_vma_formats_mapped_anon_unmapped_busy_and_truncates() {
        let mut buf = [0u8; FAULT_VMA_BUF_LEN];
        let dso = format_fault_vma(
            0x77ff_ff58_66d6,
            Some(FaultVmaInfo {
                start: 0x77ff_ff56_8000,
                end: 0x77ff_ff5b_0000,
                file_offset: Some(0x1000),
                path: "/nix/store/demo/libnftnl.so.11",
            }),
            false,
            &mut buf,
        );
        assert_eq!(
            dso,
            "[0x77ffff568000-0x77ffff5b0000) off=0x1f6d6 path=/nix/store/demo/libnftnl.so.11"
        );

        let anon = format_fault_vma(
            0x4010,
            Some(FaultVmaInfo {
                start: 0x4000,
                end: 0x5000,
                file_offset: None,
                path: "",
            }),
            false,
            &mut buf,
        );
        assert_eq!(anon, "[0x4000-0x5000) path=[anon]");
        assert_eq!(
            format_fault_vma(0x1234, None, false, &mut buf),
            "<unmapped>"
        );
        assert_eq!(
            format_fault_vma(0x1234, None, true, &mut buf),
            "<vma-lock-busy>"
        );
        assert_eq!(
            compute_fault_file_offset(0x1001, 0x1000, 0x2000, Some(u64::MAX)),
            None
        );

        let mut tiny = [0u8; 24];
        let tiny_len = tiny.len();
        let long_path = "éééééééééééééééééééé";
        let truncated = format_fault_vma(
            0x10,
            Some(FaultVmaInfo {
                start: 0x0,
                end: 0x100,
                file_offset: None,
                path: long_path,
            }),
            false,
            &mut tiny,
        );
        assert!(truncated.len() <= tiny_len);
        assert!(truncated.starts_with("[0x0-0x100) path="));
    }
}

/// Recommended stack buffer size for zero-allocation `SIGSEGV` VMA formatting.
pub const FAULT_VMA_BUF_LEN: usize = 192;

/// Backing VMA metadata describing the faulting instruction pointer (`rip`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultVmaInfo<'a> {
    /// Inclusive mapping start virtual address.
    pub start: u64,
    /// Exclusive mapping end virtual address.
    pub end: u64,
    /// Backing file offset at `start`, or `None` for anonymous mappings.
    pub file_offset: Option<u64>,
    /// Backing path or label (empty renders as `[anon]`).
    pub path: &'a str,
}

/// Computes `file_offset + (rip - start)` when `rip` lies in `[start, end)`.
#[must_use]
pub const fn compute_fault_file_offset(
    rip: u64,
    start: u64,
    end: u64,
    file_offset: Option<u64>,
) -> Option<u64> {
    let Some(base) = file_offset else {
        return None;
    };
    if rip < start || rip >= end {
        return None;
    }
    base.checked_add(rip - start)
}

struct FixedUtf8Buf<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for FixedUtf8Buf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let avail = self.buf.len().saturating_sub(self.len);
        if avail == 0 {
            return Ok(());
        }
        let mut take = s.len().min(avail);
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        if take > 0 {
            let end = self.len + take;
            self.buf[self.len..end].copy_from_slice(&s.as_bytes()[..take]);
            self.len = end;
        }
        Ok(())
    }
}

/// Formats a faulting `rip` VMA descriptor into `out` with zero heap allocation.
///
/// Truncates cleanly on a UTF-8 character boundary if `out` is smaller than the
/// formatted path.
#[must_use]
pub fn format_fault_vma<'out>(
    rip: u64,
    vma: Option<FaultVmaInfo<'_>>,
    lock_busy: bool,
    out: &'out mut [u8],
) -> &'out str {
    let mut w = FixedUtf8Buf { buf: out, len: 0 };
    if lock_busy {
        let _ = w.write_str("<vma-lock-busy>");
    } else if let Some(info) = vma {
        let label = if info.path.is_empty() {
            "[anon]"
        } else {
            info.path
        };
        if let Some(off) = compute_fault_file_offset(rip, info.start, info.end, info.file_offset) {
            let _ = write!(
                w,
                "[0x{:x}-0x{:x}) off=0x{:x} path={label}",
                info.start, info.end, off
            );
        } else {
            let _ = write!(w, "[0x{:x}-0x{:x}) path={label}", info.start, info.end);
        }
    } else {
        let _ = w.write_str("<unmapped>");
    }
    let written = w.len;
    core::str::from_utf8(&out[..written]).unwrap_or("<fmt-err>")
}

#[cfg(kani)]
mod kani_proofs {
    use super::compute_fault_file_offset;

    #[kani::proof]
    fn kani_compute_fault_file_offset_bounded() {
        let rip: u64 = kani::any();
        let start: u64 = kani::any();
        let end: u64 = kani::any();
        let has_base: bool = kani::any();
        let base_val: u64 = kani::any();
        let base = if has_base { Some(base_val) } else { None };
        match compute_fault_file_offset(rip, start, end, base) {
            Some(off) => {
                assert!(has_base);
                assert!(rip >= start && rip < end);
                assert!(off >= base_val);
                assert!(off - base_val == rip - start);
            }
            None => {
                assert!(
                    !has_base
                        || rip < start
                        || rip >= end
                        || base_val.checked_add(rip - start).is_none()
                );
            }
        }
    }
}
