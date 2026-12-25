//! `sched_setattr(2)` `uclamp` flag validation, cgroup v2
//! `cpu.uclamp.{min,max}` parsing/formatting, and Linux `cpufreq`/`x3d` sysfs
//! ABI formatters (`DAB-534`). Zero heap allocation, zero floats.

use crate::CpufreqError;
use crate::pelt::SCHED_CAPACITY_SCALE;
use crate::uclamp::UclampRange;

/// Linux `SCHED_FLAG_KEEP_POLICY` (`0x08`).
pub const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
/// Linux `SCHED_FLAG_UTIL_CLAMP_MIN` (`0x20`).
pub const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
/// Linux `SCHED_FLAG_UTIL_CLAMP_MAX` (`0x40`).
pub const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;
/// Combined `SCHED_FLAG_UTIL_CLAMP` mask (`0x60`).
pub const SCHED_FLAG_UTIL_CLAMP: u64 = SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX;
/// Supported flag bits accepted by [`apply_sched_setattr_uclamp`].
pub const SCHED_FLAG_SUPPORTED_MASK: u64 = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_UTIL_CLAMP;

/// Apply a `sched_setattr(2)` utilization clamp update against current task
/// bounds and system-wide ceiling, failing closed on unknown flags, values
/// above `SCHED_CAPACITY_SCALE`, or inverted `min > max`.
pub const fn apply_sched_setattr_uclamp(
    current: UclampRange,
    flags: u64,
    req_min: u32,
    req_max: u32,
    sys: UclampRange,
) -> Result<UclampRange, CpufreqError> {
    if (flags & !SCHED_FLAG_SUPPORTED_MASK) != 0 {
        return Err(CpufreqError::InvalidConfig);
    }
    let next_min = if (flags & SCHED_FLAG_UTIL_CLAMP_MIN) != 0 {
        if req_min > SCHED_CAPACITY_SCALE {
            return Err(CpufreqError::InvalidClamp);
        }
        req_min
    } else {
        current.min
    };
    let next_max = if (flags & SCHED_FLAG_UTIL_CLAMP_MAX) != 0 {
        if req_max > SCHED_CAPACITY_SCALE {
            return Err(CpufreqError::InvalidClamp);
        }
        req_max
    } else {
        current.max
    };
    if next_min > next_max {
        return Err(CpufreqError::InvalidClamp);
    }
    let capped_max = if next_max > sys.max {
        sys.max
    } else {
        next_max
    };
    let bounded_min = if next_min > capped_max {
        capped_max
    } else {
        next_min
    };
    Ok(UclampRange {
        min: bounded_min,
        max: capped_max,
    })
}

/// Parse a cgroup v2 `cpu.uclamp.{min,max}` write string (`"max"` or integer
/// percentage `0..=100` with optional trailing `\n`) into `0..=1024`.
pub fn parse_cgroup_uclamp(raw: &str) -> Result<u32, CpufreqError> {
    let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
    if trimmed == "max" {
        return Ok(SCHED_CAPACITY_SCALE);
    }
    let b = trimmed.as_bytes();
    if b.is_empty() || b.len() > 3 {
        return Err(CpufreqError::InvalidClamp);
    }
    let mut val = 0u32;
    let mut i = 0;
    while i < b.len() {
        let ch = b[i];
        if !ch.is_ascii_digit() {
            return Err(CpufreqError::InvalidClamp);
        }
        val = val * 10 + (ch - b'0') as u32;
        i += 1;
    }
    if val > 100 {
        return Err(CpufreqError::InvalidClamp);
    }
    Ok((val * SCHED_CAPACITY_SCALE) / 100)
}

/// Format a `0..=1024` `uclamp` value into cgroup v2 ABI text (`"max\n"` or
/// integer percentage `"N\n"`), returning the number of bytes written.
pub fn format_cgroup_uclamp(val: u32, buf: &mut [u8; 16]) -> Result<usize, CpufreqError> {
    if val > SCHED_CAPACITY_SCALE {
        return Err(CpufreqError::InvalidClamp);
    }
    if val == SCHED_CAPACITY_SCALE {
        buf[0..4].copy_from_slice(b"max\n");
        return Ok(4);
    }
    let pct = (val * 100) / SCHED_CAPACITY_SCALE;
    Ok(format_u32_line(pct, buf))
}

/// Format an unsigned 32-bit integer followed by `\n` into `buf` (zero heap).
#[must_use]
pub fn format_u32_line(mut val: u32, buf: &mut [u8; 16]) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if val == 0 {
        buf[0] = b'0';
        buf[1] = b'\n';
        return 2;
    }
    while val > 0 {
        tmp[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
    }
    let mut i = 0usize;
    while i < n {
        buf[i] = tmp[n - 1 - i];
        i += 1;
    }
    buf[n] = b'\n';
    n + 1
}

/// Format a Linux `cpufreq` `scaling_governor` sysfs line (`"<name>\n"`).
pub fn format_cpufreq_governor_line(name: &str, buf: &mut [u8; 32]) -> Result<usize, CpufreqError> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() >= buf.len() {
        return Err(CpufreqError::UnknownGovernor);
    }
    let mut i = 0;
    while i < b.len() {
        let ch = b[i];
        if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'_' || ch == b'-') {
            return Err(CpufreqError::UnknownGovernor);
        }
        buf[i] = ch;
        i += 1;
    }
    buf[i] = b'\n';
    Ok(i + 1)
}

/// Format an `AMDI0101` `amd_x3d_mode` sysfs line (`"cache\n"` or `"frequency\n"`).
#[must_use]
pub fn format_x3d_mode_line(is_cache_mode: bool, buf: &mut [u8; 16]) -> usize {
    if is_cache_mode {
        buf[0..6].copy_from_slice(b"cache\n");
        6
    } else {
        buf[0..10].copy_from_slice(b"frequency\n");
        10
    }
}

/// Parse an `AMDI0101` `amd_x3d_mode` sysfs write (`"cache"` -> `true`,
/// `"frequency"` -> `false`, optional single trailing `\n`).
pub fn parse_x3d_mode_str(raw: &str) -> Result<bool, CpufreqError> {
    match raw.strip_suffix('\n').unwrap_or(raw) {
        "cache" => Ok(true),
        "frequency" => Ok(false),
        _ => Err(CpufreqError::InvalidConfig),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sched_setattr_uclamp_enforces_flags_and_bounds() {
        let curr = UclampRange::new(0, 1024).unwrap();
        let sys = UclampRange::new(0, 800).unwrap();
        let out =
            apply_sched_setattr_uclamp(curr, SCHED_FLAG_UTIL_CLAMP, 200, 900, sys).expect("ok");
        assert_eq!(out, UclampRange::new(200, 800).unwrap());
        assert_eq!(
            apply_sched_setattr_uclamp(curr, 1 << 30, 0, 100, sys),
            Err(CpufreqError::InvalidConfig)
        );
        assert_eq!(
            apply_sched_setattr_uclamp(curr, SCHED_FLAG_UTIL_CLAMP, 500, 100, sys),
            Err(CpufreqError::InvalidClamp)
        );
    }

    #[test]
    fn cgroup_uclamp_and_sysfs_formatters_roundtrip() {
        assert_eq!(parse_cgroup_uclamp("max\n"), Ok(1024));
        assert_eq!(parse_cgroup_uclamp("0"), Ok(0));
        assert_eq!(parse_cgroup_uclamp("50\n"), Ok(512));
        assert_eq!(parse_cgroup_uclamp("101"), Err(CpufreqError::InvalidClamp));
        assert_eq!(parse_cgroup_uclamp("-1"), Err(CpufreqError::InvalidClamp));

        let mut buf = [0u8; 16];
        let n = format_cgroup_uclamp(1024, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"max\n");
        let n = format_cgroup_uclamp(512, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"50\n");

        let n = format_u32_line(4_800_000, &mut buf);
        assert_eq!(&buf[..n], b"4800000\n");

        let mut gbuf = [0u8; 32];
        let n = format_cpufreq_governor_line("schedutil", &mut gbuf).unwrap();
        assert_eq!(&gbuf[..n], b"schedutil\n");
        assert!(format_cpufreq_governor_line("BAD GOV", &mut gbuf).is_err());

        let n = format_x3d_mode_line(true, &mut buf);
        assert_eq!(&buf[..n], b"cache\n");
        let n = format_x3d_mode_line(false, &mut buf);
        assert_eq!(&buf[..n], b"frequency\n");
        assert_eq!(parse_x3d_mode_str("cache\n"), Ok(true));
        assert_eq!(parse_x3d_mode_str("frequency"), Ok(false));
        assert!(parse_x3d_mode_str("turbo").is_err());
    }
}

#[cfg(kani)]
mod uclamp_sysfs_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_sched_setattr_uclamp_stays_in_sys_max() {
        let cur_min: u32 = kani::any();
        let cur_max: u32 = kani::any();
        let sys_min: u32 = kani::any();
        let sys_max: u32 = kani::any();
        if let (Ok(curr), Ok(sys)) = (
            UclampRange::new(cur_min, cur_max),
            UclampRange::new(sys_min, sys_max),
        ) {
            let flags: u64 = kani::any();
            let req_min: u32 = kani::any();
            let req_max: u32 = kani::any();
            if let Ok(out) = apply_sched_setattr_uclamp(curr, flags, req_min, req_max, sys) {
                assert!(out.min <= out.max);
                assert!(out.max <= sys.max);
                assert!(out.max <= SCHED_CAPACITY_SCALE);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_format_u32_line_ends_with_newline() {
        let val: u32 = kani::any();
        let mut buf = [0u8; 16];
        let n = format_u32_line(val, &mut buf);
        assert!(n >= 2 && n <= 11);
        assert!(buf[n - 1] == b'\n');
    }
}
