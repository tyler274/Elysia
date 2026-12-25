//! PMU ring wraparound, sampling-period floor (anti-NMI-storm), and
//! `perf_event_paranoid` kernel-PC redaction safeguards (`DAB-1297`, `DAB-1213`).

use crate::PerfError;

#[cfg(loom)]
use loom::sync::atomic::{AtomicI32, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicI32, Ordering};

/// Hard minimum sampling period to prevent NMI/PMI interrupt storms.
pub const PERF_MIN_SAMPLE_PERIOD: u64 = 1000;
/// Maximum allowed sampling period.
pub const PERF_MAX_SAMPLE_PERIOD: u64 = 1_000_000_000_000;
/// `perf_event_paranoid` level at or above which unprivileged callers have
/// kernel instruction pointers redacted.
pub const PERF_PARANOID_KERNEL_REDACT_LEVEL: i32 = 2;
/// Lowest canonical higher-half x86_64 kernel virtual address.
pub const PERF_KERNEL_ADDR_MIN: u64 = 0xFFFF_8000_0000_0000;
/// PCIe/MSR 64-bit all-ones poison value.
pub const PERF_POISON_MSR_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Validates a requested PMU sampling period against the anti-storm floor,
/// upper bound, and all-ones poison sentinel.
pub const fn validate_sample_period(period: u64, requested_floor: u64) -> Result<u64, PerfError> {
    if period == PERF_POISON_MSR_U64 {
        return Err(PerfError::HardwareUnavailable);
    }
    let eff_floor = if requested_floor > PERF_MIN_SAMPLE_PERIOD {
        requested_floor
    } else {
        PERF_MIN_SAMPLE_PERIOD
    };
    if period < eff_floor || period > PERF_MAX_SAMPLE_PERIOD {
        return Err(PerfError::InvalidValue);
    }
    Ok(period)
}

/// Redacts poison or unauthorized kernel instruction pointers according to
/// `perf_event_paranoid` and caller `CAP_PERFMON` privilege.
#[must_use]
pub const fn redact_sample_ip(ip: u64, paranoid: i32, has_cap_perfmon: bool) -> u64 {
    if ip == PERF_POISON_MSR_U64 {
        return 0;
    }
    if !has_cap_perfmon
        && paranoid >= PERF_PARANOID_KERNEL_REDACT_LEVEL
        && ip >= PERF_KERNEL_ADDR_MIN
    {
        return 0;
    }
    ip
}

/// Validates PMU ring `(head, tail, capacity)` wraparound invariants and returns
/// the masked byte offset `head & (capacity - 1)`.
pub const fn checked_ring_offset(head: u64, tail: u64, capacity: u64) -> Result<u64, PerfError> {
    if capacity == 0 || !capacity.is_power_of_two() {
        return Err(PerfError::InvalidValue);
    }
    let used = head.wrapping_sub(tail);
    if used > capacity {
        return Err(PerfError::CorruptRecord);
    }
    Ok(head & (capacity - 1))
}

/// Lock-free monotonic `perf_event_paranoid` latch.
///
/// The restriction level may only be raised (`raise_level`), never downgraded.
pub struct PerfParanoidPolicy {
    level: AtomicI32,
}

impl PerfParanoidPolicy {
    /// Creates a policy initialized to `initial_level`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new(initial_level: i32) -> Self {
        Self {
            level: AtomicI32::new(initial_level),
        }
    }

    /// Creates a policy initialized to `initial_level`.
    #[cfg(loom)]
    #[must_use]
    pub fn new(initial_level: i32) -> Self {
        Self {
            level: AtomicI32::new(initial_level),
        }
    }

    /// Reads the current paranoid level with `Acquire` ordering.
    #[must_use]
    pub fn level(&self) -> i32 {
        self.level.load(Ordering::Acquire)
    }

    /// Monotonically raises the paranoid restriction level. Calls with a value
    /// less than or equal to the current level are no-ops.
    pub fn raise_level(&self, candidate: i32) -> i32 {
        let mut cur = self.level.load(Ordering::Acquire);
        loop {
            if candidate <= cur {
                return cur;
            }
            match self.level.compare_exchange_weak(
                cur,
                candidate,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return candidate,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Applies [`redact_sample_ip`] against the current atomic paranoid level.
    #[must_use]
    pub fn filter_ip(&self, ip: u64, has_cap_perfmon: bool) -> u64 {
        redact_sample_ip(ip, self.level(), has_cap_perfmon)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_period_floor_redaction_and_ring_offset() {
        assert_eq!(
            validate_sample_period(PERF_POISON_MSR_U64, 0),
            Err(PerfError::HardwareUnavailable)
        );
        assert_eq!(validate_sample_period(999, 0), Err(PerfError::InvalidValue));
        assert_eq!(validate_sample_period(1000, 0), Ok(1000));
        assert_eq!(
            validate_sample_period(1500, 2000),
            Err(PerfError::InvalidValue)
        );
        assert_eq!(validate_sample_period(2000, 2000), Ok(2000));
        assert_eq!(
            validate_sample_period(PERF_MAX_SAMPLE_PERIOD + 1, 0),
            Err(PerfError::InvalidValue)
        );

        let k_ip = 0xFFFF_8000_0010_0000;
        assert_eq!(redact_sample_ip(PERF_POISON_MSR_U64, 0, true), 0);
        assert_eq!(redact_sample_ip(k_ip, 2, false), 0);
        assert_eq!(redact_sample_ip(k_ip, 2, true), k_ip);
        assert_eq!(redact_sample_ip(0x40_0000, 3, false), 0x40_0000);

        assert_eq!(checked_ring_offset(u64::MAX, u64::MAX - 8, 64), Ok(63));
        assert_eq!(
            checked_ring_offset(70, 0, 64),
            Err(PerfError::CorruptRecord)
        );
        assert_eq!(checked_ring_offset(0, 0, 63), Err(PerfError::InvalidValue));

        let pol = PerfParanoidPolicy::new(1);
        assert_eq!(pol.raise_level(3), 3);
        assert_eq!(pol.raise_level(0), 3);
        assert_eq!(pol.filter_ip(k_ip, false), 0);
    }
}
