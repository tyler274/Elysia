//! Pure-safe POSIX interval timer (`getitimer` / `setitimer` / `alarm`)
//! types, `timeval` conversion/validation, and expiration arithmetic.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Pure-safe POSIX interval timers (`timer_create`..`timer_delete`).
pub mod posix;
pub use posix::*;

use core::time::Duration;

/// Microseconds per second.
pub const USECS_PER_SEC: i64 = 1_000_000;
/// Minimum non-zero periodic interval in nanoseconds (1 us) to prevent
/// sub-microsecond timer wakeup storms (`CWE-400`/`CWE-835`).
pub const MIN_ITIMER_INTERVAL_NANOS: u64 = 1_000;
/// Linux `RUSAGE_SELF` selector for `getrusage(2)`.
pub const RUSAGE_SELF: i32 = 0;
/// Linux `RUSAGE_CHILDREN` selector for `getrusage(2)`.
pub const RUSAGE_CHILDREN: i32 = -1;
/// Linux `RUSAGE_THREAD` selector for `getrusage(2)`.
pub const RUSAGE_THREAD: i32 = 1;
/// Linux `getrusage(2)` `x86_64` syscall number.
pub const SYS_GETRUSAGE_X86_64: u32 = 98;
/// Linux `getrusage(2)` `aarch64` syscall number.
pub const SYS_GETRUSAGE_AARCH64: u32 = 0xa5;

/// Validated `who` selector passed to `getrusage(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RUsageWho {
    /// Calling process (`RUSAGE_SELF = 0`).
    SelfProcess,
    /// Terminated/waited-for children (`RUSAGE_CHILDREN = -1`).
    Children,
    /// Calling thread (`RUSAGE_THREAD = 1`).
    Thread,
}

impl TryFrom<i32> for RUsageWho {
    type Error = ITimerError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            RUSAGE_SELF => Ok(Self::SelfProcess),
            RUSAGE_CHILDREN => Ok(Self::Children),
            RUSAGE_THREAD => Ok(Self::Thread),
            _ => Err(ITimerError::InvalidValue),
        }
    }
}

/// Converts a tick counter at frequency `hz` into a normalized POSIX `(tv_sec, tv_usec)`
/// pair with `0 <= tv_usec < USECS_PER_SEC`. Returns `(0, 0)` when `hz == 0`.
#[must_use]
pub const fn ticks_to_timeval(ticks: u64, hz: u64) -> (i64, i64) {
    if hz == 0 {
        return (0, 0);
    }
    let secs = ticks / hz;
    let rem_ticks = (ticks % hz) as u128;
    let usec = ((rem_ticks * (USECS_PER_SEC as u128)) / (hz as u128)) as i64;
    let clamped_secs = if secs > i64::MAX as u64 {
        i64::MAX
    } else {
        secs as i64
    };
    (clamped_secs, usec)
}

/// Error returned by interval timer validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ITimerError {
    /// Invalid timer type or out-of-range `timeval` fields (`EINVAL`).
    InvalidValue,
}

/// POSIX interval timer domain.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ITimerType {
    /// `ITIMER_REAL`: decrements in wall/monotonic real time and raises `SIGALRM`.
    Real = 0,
    /// `ITIMER_VIRTUAL`: decrements only while executing in userspace.
    Virtual = 1,
    /// `ITIMER_PROF`: decrements while executing in user or kernel mode.
    Prof = 2,
}

impl TryFrom<i32> for ITimerType {
    type Error = ITimerError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Real),
            1 => Ok(Self::Virtual),
            2 => Ok(Self::Prof),
            _ => Err(ITimerError::InvalidValue),
        }
    }
}

/// Converts a POSIX `(tv_sec, tv_usec)` pair into a [`Duration`].
pub const fn timeval_to_duration(tv_sec: i64, tv_usec: i64) -> Result<Duration, ITimerError> {
    if tv_sec < 0 || tv_usec < 0 || tv_usec >= USECS_PER_SEC {
        return Err(ITimerError::InvalidValue);
    }
    Ok(Duration::new(tv_sec as u64, (tv_usec as u32) * 1000))
}

/// Converts a [`Duration`] into a POSIX `(tv_sec, tv_usec)` pair, clamping
/// seconds at `i64::MAX` to avoid signed wraparound (`CWE-190`).
#[must_use]
pub const fn duration_to_timeval(d: Duration) -> (i64, i64) {
    let secs = d.as_secs();
    let tv_sec = if secs > i64::MAX as u64 {
        i64::MAX
    } else {
        secs as i64
    };
    (tv_sec, d.subsec_micros() as i64)
}

/// Validates a periodic `it_interval` duration: `Duration::ZERO` (one-shot) is
/// permitted, while sub-microsecond non-zero intervals are rejected (`CWE-835`).
pub const fn validate_periodic_interval(interval: Duration) -> Result<Duration, ITimerError> {
    if interval.is_zero() {
        return Ok(interval);
    }
    if interval.as_nanos() < MIN_ITIMER_INTERVAL_NANOS as u128 {
        return Err(ITimerError::InvalidValue);
    }
    Ok(interval)
}

/// Returns `true` when an `it_value` pair disables the timer.
#[must_use]
pub const fn is_disabled(tv_sec: i64, tv_usec: i64) -> bool {
    tv_sec == 0 && tv_usec == 0
}

/// Returns `true` when an `it_interval` pair represents a one-shot timer.
#[must_use]
pub const fn is_oneshot(tv_sec: i64, tv_usec: i64) -> bool {
    tv_sec == 0 && tv_usec == 0
}

/// Computes the seconds value returned by `alarm(2)` for a remaining duration.
///
/// Sub-second remaining times less than one full second round up to `1`,
/// matching POSIX `alarm(2)` so callers know an alarm is still armed.
#[must_use]
pub const fn alarm_remaining_secs(remaining: Duration) -> u64 {
    let secs = remaining.as_secs();
    if remaining.subsec_nanos() > 0 && secs == 0 {
        1
    } else {
        secs
    }
}

/// Advances a periodic timer's deadline relative to `now_nanos`.
///
/// If the scheduled deadline `prev_next_nanos + interval_nanos` is already in
/// the past (`<= now_nanos`), rebases to `now_nanos + interval_nanos`.
#[must_use]
pub const fn next_periodic_nanos(prev_next_nanos: u64, now_nanos: u64, interval_nanos: u64) -> u64 {
    let candidate = prev_next_nanos.saturating_add(interval_nanos);
    if candidate <= now_nanos {
        now_nanos.saturating_add(interval_nanos)
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn itimer_type_decode() {
        assert_eq!(ITimerType::try_from(0), Ok(ITimerType::Real));
        assert_eq!(ITimerType::try_from(1), Ok(ITimerType::Virtual));
        assert_eq!(ITimerType::try_from(2), Ok(ITimerType::Prof));
        assert_eq!(ITimerType::try_from(-1), Err(ITimerError::InvalidValue));
        assert_eq!(ITimerType::try_from(3), Err(ITimerError::InvalidValue));
    }

    #[test]
    fn timeval_round_trip_and_bounds() {
        assert_eq!(timeval_to_duration(-1, 0), Err(ITimerError::InvalidValue));
        assert_eq!(timeval_to_duration(0, -1), Err(ITimerError::InvalidValue));
        assert_eq!(
            timeval_to_duration(0, USECS_PER_SEC),
            Err(ITimerError::InvalidValue)
        );
        let d = timeval_to_duration(5, 123_456).unwrap();
        assert_eq!(d, Duration::new(5, 123_456_000));
        assert_eq!(duration_to_timeval(d), (5, 123_456));
        // Maximum sub-second nanoseconds must yield tv_usec < 1_000_000 so
        // callers computing tv_usec * 1000 (e.g. OpenZFS cv_timedwait_hires)
        // never pass tv_nsec >= 1_000_000_000 to pthread_cond_timedwait.
        let (sec, usec) = duration_to_timeval(Duration::new(1_700_000_000, 999_999_999));
        assert_eq!((sec, usec), (1_700_000_000, 999_999));
        assert!(usec < USECS_PER_SEC);
        assert!(usec * 1000 < 1_000_000_000);
        assert_eq!(
            timeval_to_duration(1_700_000_000, 999_999_999),
            Err(ITimerError::InvalidValue)
        );
        assert!(is_disabled(0, 0));
        assert!(!is_disabled(0, 1));
        assert!(is_oneshot(0, 0));
        assert!(!is_oneshot(1, 0));
    }

    #[test]
    fn alarm_rounding_and_periodic_catchup() {
        assert_eq!(alarm_remaining_secs(Duration::ZERO), 0);
        assert_eq!(alarm_remaining_secs(Duration::from_millis(1)), 1);
        assert_eq!(alarm_remaining_secs(Duration::from_millis(1999)), 1);
        assert_eq!(alarm_remaining_secs(Duration::from_secs(3)), 3);

        assert_eq!(next_periodic_nanos(100, 120, 50), 150);
        assert_eq!(next_periodic_nanos(100, 200, 50), 250);
        assert_eq!(next_periodic_nanos(u64::MAX - 5, 10, 20), u64::MAX);
        assert_eq!(next_periodic_nanos(10, u64::MAX - 5, 20), u64::MAX);
    }

    #[test]
    fn rusage_who_and_ticks_conversion() {
        assert_eq!(RUsageWho::try_from(RUSAGE_SELF), Ok(RUsageWho::SelfProcess));
        assert_eq!(
            RUsageWho::try_from(RUSAGE_CHILDREN),
            Ok(RUsageWho::Children)
        );
        assert_eq!(RUsageWho::try_from(RUSAGE_THREAD), Ok(RUsageWho::Thread));
        assert_eq!(RUsageWho::try_from(2), Err(ITimerError::InvalidValue));
        assert_eq!(RUsageWho::try_from(-2), Err(ITimerError::InvalidValue));

        assert_eq!(ticks_to_timeval(100, 0), (0, 0));
        assert_eq!(ticks_to_timeval(250, 100), (2, 500_000));
        assert_eq!(ticks_to_timeval(1, 100), (0, 10_000));
        assert_eq!(ticks_to_timeval(u64::MAX, 1), (i64::MAX, 0));
    }

    #[test]
    fn security_duration_to_timeval_clamps_and_rejects_storm_interval() {
        // CWE-190: Duration::MAX must clamp to i64::MAX instead of wrapping to -1.
        assert_eq!(duration_to_timeval(Duration::MAX), (i64::MAX, 999_999));
        assert_eq!(
            duration_to_timeval(Duration::new(i64::MAX as u64 + 1, 0)),
            (i64::MAX, 0)
        );

        // CWE-835: zero is one-shot (allowed), sub-microsecond non-zero rejected.
        assert_eq!(
            validate_periodic_interval(Duration::ZERO),
            Ok(Duration::ZERO)
        );
        assert_eq!(
            validate_periodic_interval(Duration::from_nanos(1)),
            Err(ITimerError::InvalidValue)
        );
        assert_eq!(
            validate_periodic_interval(Duration::from_nanos(999)),
            Err(ITimerError::InvalidValue)
        );
        assert_eq!(
            validate_periodic_interval(Duration::from_nanos(MIN_ITIMER_INTERVAL_NANOS)),
            Ok(Duration::from_nanos(MIN_ITIMER_INTERVAL_NANOS))
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_duration_to_timeval_non_negative_and_bounded() {
        let secs: u64 = kani::any();
        let subsec_ns: u32 = kani::any();
        if subsec_ns < 1_000_000_000 {
            let (tv_sec, tv_usec) = duration_to_timeval(Duration::new(secs, subsec_ns));
            assert!(tv_sec >= 0);
            assert!(tv_usec >= 0 && tv_usec < USECS_PER_SEC);
            if secs > i64::MAX as u64 {
                assert!(tv_sec == i64::MAX);
            }
        }
    }

    #[kani::proof]
    fn kani_timeval_to_duration_rejects_out_of_range() {
        let tv_sec: i64 = kani::any();
        let tv_usec: i64 = kani::any();
        match timeval_to_duration(tv_sec, tv_usec) {
            Ok(d) => {
                assert!(tv_sec >= 0);
                assert!(tv_usec >= 0 && tv_usec < USECS_PER_SEC);
                assert_eq!(d.as_secs(), tv_sec as u64);
                assert_eq!(d.subsec_nanos(), (tv_usec as u32) * 1000);
                assert!(d.subsec_nanos() < 1_000_000_000);
            }
            Err(ITimerError::InvalidValue) => {
                assert!(tv_sec < 0 || tv_usec < 0 || tv_usec >= USECS_PER_SEC);
            }
        }
    }

    #[kani::proof]
    fn kani_rusage_who_and_ticks_to_timeval() {
        let who: i32 = kani::any();
        match RUsageWho::try_from(who) {
            Ok(RUsageWho::SelfProcess) => assert_eq!(who, 0),
            Ok(RUsageWho::Children) => assert_eq!(who, -1),
            Ok(RUsageWho::Thread) => assert_eq!(who, 1),
            Err(ITimerError::InvalidValue) => assert!(who < -1 || who > 1),
        }

        let ticks: u64 = kani::any();
        let hz_sel: u8 = kani::any();
        let hz: u64 = match hz_sel % 7 {
            0 => 0,
            1 => 1,
            2 => 100,
            3 => 1_000,
            4 => 1_000_000,
            5 => 1_000_000_000,
            _ => u64::MAX,
        };
        let (sec, usec) = ticks_to_timeval(ticks, hz);
        assert!(sec >= 0);
        assert!(usec >= 0 && usec < USECS_PER_SEC);
        if hz == 0 {
            assert_eq!((sec, usec), (0, 0));
        }
    }
}
