//! Pure-safe `#![no_std]` MC146818 CMOS real-time clock decoder and
//! Unix-epoch converter for Elysia `x86_64` guests (`DAB-3486`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// MC146818 CMOS index/address port.
pub const CMOS_INDEX_PORT: u16 = 0x70;
/// MC146818 CMOS data port.
pub const CMOS_DATA_PORT: u16 = 0x71;

/// Seconds register (`0x00`).
pub const REG_SECONDS: u8 = 0x00;
/// Minutes register (`0x02`).
pub const REG_MINUTES: u8 = 0x02;
/// Hours register (`0x04`).
pub const REG_HOURS: u8 = 0x04;
/// Day-of-month register (`0x07`).
pub const REG_DAY: u8 = 0x07;
/// Month register (`0x08`).
pub const REG_MONTH: u8 = 0x08;
/// Two-digit year register (`0x09`).
pub const REG_YEAR: u8 = 0x09;
/// Status Register A (`0x0A`, contains `UIP` bit).
pub const REG_STATUS_A: u8 = 0x0A;
/// Status Register B (`0x0B`, contains `24H` and `DM` mode bits).
pub const REG_STATUS_B: u8 = 0x0B;
/// Common PC/ACPI century register (`0x32`).
pub const REG_CENTURY: u8 = 0x32;

/// Status Register A bit 7: Update In Progress.
pub const STATUS_A_UIP: u8 = 0x80;
/// Status Register B bit 1: 24-hour mode (clear = 12-hour AM/PM).
pub const STATUS_B_24H: u8 = 0x02;
/// Status Register B bit 2: Binary mode (clear = BCD).
pub const STATUS_B_DM_BINARY: u8 = 0x04;
/// Hours register bit 7 in 12-hour mode: PM flag.
pub const HOUR_PM_BIT: u8 = 0x80;

/// Maximum `UIP` poll iterations before giving up (avoids hang on bad hardware).
pub const MAX_UIP_SPINS: usize = 10_000;
/// Maximum consecutive double-read stabilization attempts.
pub const MAX_STABLE_READS: usize = 8;

/// Raw snapshot of MC146818 date/time registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawCmosReading {
    /// Raw seconds byte (`0x00`).
    pub seconds: u8,
    /// Raw minutes byte (`0x02`).
    pub minutes: u8,
    /// Raw hours byte (`0x04`).
    pub hours: u8,
    /// Raw day-of-month byte (`0x07`).
    pub day: u8,
    /// Raw month byte (`0x08`).
    pub month: u8,
    /// Raw two-digit year byte (`0x09`).
    pub year: u8,
    /// Raw century byte (`0x32`, `0` or `0xFF` when absent).
    pub century: u8,
    /// Raw Status Register B byte (`0x0B`).
    pub status_b: u8,
}

/// Validated Gregorian UTC date and time decoded from CMOS registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedDateTime {
    /// Full Gregorian year (`>= 1970`).
    pub year: u32,
    /// Month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=days_in_month(year, month)`).
    pub day: u8,
    /// Hour (`0..=23`).
    pub hour: u8,
    /// Minute (`0..=59`).
    pub minute: u8,
    /// Second (`0..=59`).
    pub second: u8,
}

/// Converts a single BCD byte to binary, rejecting non-decimal nibbles (`> 9`).
#[inline]
pub const fn bcd_to_bin(val: u8) -> Option<u8> {
    let hi = val >> 4;
    let lo = val & 0x0F;
    if hi > 9 || lo > 9 {
        return None;
    }
    Some(hi * 10 + lo)
}

/// Returns `true` if `year` is a Gregorian leap year.
#[inline]
pub const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Returns the number of days in `month` (`1..=12`) for Gregorian `year`.
#[inline]
pub const fn days_in_month(year: u32, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Converts a valid Gregorian date `(year, month, day)` to days since
/// `1970-01-01` using Howard Hinnant's branch-free civil calendar formula.
#[inline]
pub const fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let m = month as i64;
    let y = year - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[inline]
const fn convert_reg(b: u8, is_binary: bool) -> Option<u8> {
    if is_binary { Some(b) } else { bcd_to_bin(b) }
}

/// Decodes and validates a [`RawCmosReading`] into a [`DecodedDateTime`].
///
/// Fails closed (`None`) on floating-bus `0xFF`, invalid BCD nibbles, or any
/// out-of-range calendar/time component (including years prior to `1970`).
pub const fn decode_cmos_datetime(raw: RawCmosReading) -> Option<DecodedDateTime> {
    if raw.status_b == 0xFF {
        return None;
    }
    let is_binary = (raw.status_b & STATUS_B_DM_BINARY) != 0;
    let is_24h = (raw.status_b & STATUS_B_24H) != 0;

    let second = match convert_reg(raw.seconds, is_binary) {
        Some(v) if v <= 59 => v,
        _ => return None,
    };
    let minute = match convert_reg(raw.minutes, is_binary) {
        Some(v) if v <= 59 => v,
        _ => return None,
    };
    let is_pm = !is_24h && (raw.hours & HOUR_PM_BIT) != 0;
    let raw_hour = if is_24h {
        raw.hours
    } else {
        raw.hours & !HOUR_PM_BIT
    };
    let hour_val = match convert_reg(raw_hour, is_binary) {
        Some(v) => v,
        None => return None,
    };
    let hour = if is_24h {
        if hour_val > 23 {
            return None;
        }
        hour_val
    } else {
        if hour_val == 0 || hour_val > 12 {
            return None;
        }
        match (hour_val, is_pm) {
            (12, false) => 0,
            (12, true) => 12,
            (h, false) => h,
            (h, true) => h + 12,
        }
    };

    let month = match convert_reg(raw.month, is_binary) {
        Some(v) if v >= 1 && v <= 12 => v,
        _ => return None,
    };
    let day = match convert_reg(raw.day, is_binary) {
        Some(v) if v >= 1 => v,
        _ => return None,
    };
    let year_2d = match convert_reg(raw.year, is_binary) {
        Some(v) if v <= 99 => v as u32,
        _ => return None,
    };
    let century = if raw.century == 0 || raw.century == 0xFF {
        if year_2d >= 70 { 19 } else { 20 }
    } else {
        match convert_reg(raw.century, is_binary) {
            Some(c) if c >= 19 && c <= 99 => c as u32,
            _ => return None,
        }
    };
    let year = century * 100 + year_2d;
    if year < 1970 {
        return None;
    }
    let max_day = match days_in_month(year, month) {
        Some(d) => d,
        None => return None,
    };
    if day > max_day {
        return None;
    }
    Some(DecodedDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

/// Converts a [`RawCmosReading`] directly into Unix epoch seconds (`>= 0`).
pub const fn decode_cmos_unix_secs(raw: RawCmosReading) -> Option<u64> {
    let dt = match decode_cmos_datetime(raw) {
        Some(d) => d,
        None => return None,
    };
    let days = days_from_civil(dt.year as i64, dt.month, dt.day);
    if days < 0 {
        return None;
    }
    let day_secs = match (days as u64).checked_mul(86_400) {
        Some(s) => s,
        None => return None,
    };
    let tod_secs = (dt.hour as u64) * 3_600 + (dt.minute as u64) * 60 + (dt.second as u64);
    day_secs.checked_add(tod_secs)
}

/// Reads a single raw register snapshot using caller-supplied `read_reg`.
fn sample_raw(read_reg: &mut impl FnMut(u8) -> u8) -> RawCmosReading {
    RawCmosReading {
        seconds: read_reg(REG_SECONDS),
        minutes: read_reg(REG_MINUTES),
        hours: read_reg(REG_HOURS),
        day: read_reg(REG_DAY),
        month: read_reg(REG_MONTH),
        year: read_reg(REG_YEAR),
        century: read_reg(REG_CENTURY),
        status_b: read_reg(REG_STATUS_B),
    }
}

/// Polls MC146818 until `UIP == 0`, performs a bounded double-read stability
/// check, and converts the reading into Unix epoch seconds.
///
/// Returns `None` cleanly on RTC-less floating buses (`Status A == 0xFF`),
/// `UIP` spin exhaustion, unstable reads, or invalid date/time fields.
pub fn read_cmos_unix_secs(mut read_reg: impl FnMut(u8) -> u8) -> Option<u64> {
    let mut attempt = 0usize;
    while attempt < MAX_STABLE_READS {
        let mut ready = false;
        let mut spins = 0usize;
        while spins < MAX_UIP_SPINS {
            let status_a = read_reg(REG_STATUS_A);
            if status_a == 0xFF {
                return None;
            }
            if (status_a & STATUS_A_UIP) == 0 {
                ready = true;
                break;
            }
            spins += 1;
        }
        if !ready {
            return None;
        }
        let first = sample_raw(&mut read_reg);
        let second = sample_raw(&mut read_reg);
        if first == second {
            return decode_cmos_unix_secs(first);
        }
        attempt += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bcd_2026_12_29_22_30_45() -> RawCmosReading {
        RawCmosReading {
            seconds: 0x45,
            minutes: 0x30,
            hours: 0x22,
            day: 0x29,
            month: 0x12,
            year: 0x26,
            century: 0x20,
            status_b: STATUS_B_24H,
        }
    }

    #[test]
    fn decodes_bcd_24h_and_matches_known_epoch() {
        let dt = decode_cmos_datetime(bcd_2026_12_29_22_30_45()).unwrap();
        assert_eq!(
            dt,
            DecodedDateTime {
                year: 2026,
                month: 12,
                day: 29,
                hour: 22,
                minute: 30,
                second: 45,
            }
        );
        // 2026-12-29T22:30:45Z
        assert_eq!(
            decode_cmos_unix_secs(bcd_2026_12_29_22_30_45()),
            Some(1_798_583_445)
        );
    }

    #[test]
    fn decodes_binary_and_12h_am_pm_modes() {
        let bin = RawCmosReading {
            seconds: 0,
            minutes: 0,
            hours: 0,
            day: 1,
            month: 1,
            year: 70,
            century: 0,
            status_b: STATUS_B_24H | STATUS_B_DM_BINARY,
        };
        assert_eq!(decode_cmos_unix_secs(bin), Some(0));

        // 12:15 AM -> 00:15
        let am12 = RawCmosReading {
            seconds: 0x00,
            minutes: 0x15,
            hours: 0x12,
            day: 0x01,
            month: 0x03,
            year: 0x24,
            century: 0x20,
            status_b: 0,
        };
        assert_eq!(decode_cmos_datetime(am12).unwrap().hour, 0);

        // 12:15 PM -> 12:15
        let pm12 = RawCmosReading {
            hours: 0x12 | HOUR_PM_BIT,
            ..am12
        };
        assert_eq!(decode_cmos_datetime(pm12).unwrap().hour, 12);

        // 07:15 PM -> 19:15
        let pm7 = RawCmosReading {
            hours: 0x07 | HOUR_PM_BIT,
            ..am12
        };
        assert_eq!(decode_cmos_datetime(pm7).unwrap().hour, 19);
    }

    #[test]
    fn handles_leap_years_and_rejects_invalid_dates() {
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(2100));
        let feb29_2024 = RawCmosReading {
            seconds: 0,
            minutes: 0,
            hours: 0,
            day: 0x29,
            month: 0x02,
            year: 0x24,
            century: 0x20,
            status_b: STATUS_B_24H,
        };
        assert!(decode_cmos_unix_secs(feb29_2024).is_some());
        let feb29_2026 = RawCmosReading {
            year: 0x26,
            ..feb29_2024
        };
        assert_eq!(decode_cmos_unix_secs(feb29_2026), None);
        assert_eq!(bcd_to_bin(0x2A), None);
        assert_eq!(bcd_to_bin(0xA2), None);
    }

    #[test]
    fn rejects_floating_bus_and_retries_unstable_reads() {
        assert_eq!(read_cmos_unix_secs(|_| 0xFF), None);

        let mut reads = 0usize;
        let ts = read_cmos_unix_secs(|reg| match reg {
            REG_STATUS_A => 0,
            REG_SECONDS => {
                reads += 1;
                if reads == 1 { 0x44 } else { 0x45 }
            }
            REG_MINUTES => 0x30,
            REG_HOURS => 0x22,
            REG_DAY => 0x29,
            REG_MONTH => 0x12,
            REG_YEAR => 0x26,
            REG_CENTURY => 0x20,
            REG_STATUS_B => STATUS_B_24H,
            _ => 0,
        });
        assert_eq!(ts, Some(1_798_583_445));
    }

    #[test]
    fn fails_closed_on_stuck_uip_and_always_changing_reads() {
        assert_eq!(
            read_cmos_unix_secs(|reg| if reg == REG_STATUS_A { STATUS_A_UIP } else { 0 }),
            None
        );
        let mut tick = 0u8;
        assert_eq!(
            read_cmos_unix_secs(|reg| match reg {
                REG_STATUS_A => 0,
                REG_SECONDS => {
                    tick = tick.wrapping_add(1) % 60;
                    tick
                }
                REG_MINUTES => 1,
                REG_HOURS => 1,
                REG_DAY => 1,
                REG_MONTH => 1,
                REG_YEAR => 26,
                REG_CENTURY => 20,
                REG_STATUS_B => STATUS_B_24H | STATUS_B_DM_BINARY,
                _ => 0,
            }),
            None
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_bcd_to_bin_bounded() {
        let b: u8 = kani::any();
        if let Some(v) = bcd_to_bin(b) {
            assert!(v <= 99);
            assert!((b >> 4) <= 9 && (b & 0x0F) <= 9);
        }
    }

    #[kani::proof]
    fn kani_days_in_month_range() {
        let year: u32 = kani::any();
        let month: u8 = kani::any();
        match days_in_month(year, month) {
            Some(d) => {
                assert!((1..=12).contains(&month));
                assert!((28..=31).contains(&d));
            }
            None => assert!(!(1..=12).contains(&month)),
        }
    }

    #[kani::proof]
    fn kani_decode_cmos_datetime_valid_ranges() {
        let raw = RawCmosReading {
            seconds: kani::any(),
            minutes: kani::any(),
            hours: kani::any(),
            day: kani::any(),
            month: kani::any(),
            year: kani::any(),
            century: kani::any(),
            status_b: kani::any(),
        };
        if let Some(dt) = decode_cmos_datetime(raw) {
            assert!(dt.year >= 1970);
            assert!((1..=12).contains(&dt.month));
            assert!(dt.day >= 1 && dt.day <= days_in_month(dt.year, dt.month).unwrap());
            assert!(dt.hour <= 23);
            assert!(dt.minute <= 59);
            assert!(dt.second <= 59);
        }
    }
}
