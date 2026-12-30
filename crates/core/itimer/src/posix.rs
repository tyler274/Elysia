//! Pure-safe POSIX timer (`timer_create`/`timer_settime`/`timer_gettime`/
//! `timer_getoverrun`/`timer_delete`) codecs, validation, and per-task table.

use core::time::Duration;

use crate::{ITimerError, validate_periodic_interval};

/// Nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;
/// `SIGEV_SIGNAL`: notify via process-directed signal.
pub const SIGEV_SIGNAL: i32 = 0;
/// `SIGEV_NONE`: no asynchronous notification.
pub const SIGEV_NONE: i32 = 1;
/// `SIGEV_THREAD`: unsupported in kernel space (`EINVAL`).
pub const SIGEV_THREAD: i32 = 2;
/// `SIGEV_THREAD_ID`: notify a specific thread in the same thread group.
pub const SIGEV_THREAD_ID: i32 = 4;
/// `TIMER_ABSTIME`: interpret `it_value` as an absolute clock deadline.
pub const TIMER_ABSTIME: i32 = 1;
/// Byte prefix of Linux LP64 `struct sigevent` covering `value`, `signo`, `notify`, `_tid`.
pub const SIGEVENT_HEADER_SIZE: usize = 20;
/// Byte size of Linux LP64 `struct itimerspec`.
pub const ITIMERSPEC_SIZE: usize = 32;
/// Maximum simultaneous POSIX timers per task (`CWE-400`).
pub const MAX_POSIX_TIMERS: usize = 16;
/// Linux `SIGALRM` signal number (default when `sevp == NULL`).
pub const SIGALRM_NUM: i32 = 14;
/// Maximum standard signal number supported by the kernel signal table.
pub const MAX_STD_SIGNO: i32 = 31;
/// Linux `CLOCK_REALTIME`.
pub const CLOCK_REALTIME: i32 = 0;
/// Linux `CLOCK_MONOTONIC`.
pub const CLOCK_MONOTONIC: i32 = 1;
/// Linux `CLOCK_BOOTTIME`.
pub const CLOCK_BOOTTIME: i32 = 7;
/// Linux `CLOCK_REALTIME_ALARM`.
pub const CLOCK_REALTIME_ALARM: i32 = 8;
/// Linux `CLOCK_BOOTTIME_ALARM`.
pub const CLOCK_BOOTTIME_ALARM: i32 = 9;

/// Error returned by POSIX timer operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosixTimerError {
    /// Invalid clock, `sigevent`, `itimerspec`, timer ID, or storm interval (`EINVAL`).
    InvalidValue,
    /// Per-task timer table is full (`EAGAIN`).
    Again,
}

impl From<ITimerError> for PosixTimerError {
    fn from(_: ITimerError) -> Self {
        Self::InvalidValue
    }
}

/// Timer callback namespace encoded in the top 16 bits of a kernel timer ID.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum TimerNamespace {
    /// Generic/invalid callback namespace.
    None = 0,
    /// Legacy `setitimer` / `alarm` timer.
    ITimer = 1,
    /// `timerfd` timer.
    TimerFd = 2,
    /// POSIX `timer_create` timer.
    Timer = 3,
}

impl From<u16> for TimerNamespace {
    fn from(value: u16) -> Self {
        match value {
            1 => Self::ITimer,
            2 => Self::TimerFd,
            3 => Self::Timer,
            _ => Self::None,
        }
    }
}

/// Packs `(namespace, id)` into a 64-bit kernel timer identifier.
#[must_use]
pub const fn make_timer_id(namespace: TimerNamespace, id: u32) -> u64 {
    ((namespace as u64) << 48) | (id as u64)
}

/// Extracts `(namespace, id)` from a 64-bit kernel timer identifier.
#[must_use]
pub fn parse_timer_id(timer_id: u64) -> (TimerNamespace, u32) {
    (
        TimerNamespace::from((timer_id >> 48) as u16),
        (timer_id & 0xffff_ffff) as u32,
    )
}

/// Linux POSIX `clockid_t` identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum ClockId {
    /// `CLOCK_REALTIME`.
    Realtime = 0,
    /// `CLOCK_MONOTONIC`.
    Monotonic = 1,
    /// `CLOCK_PROCESS_CPUTIME_ID`.
    ProcessCpuTimeId = 2,
    /// `CLOCK_THREAD_CPUTIME_ID`.
    ThreadCpuTimeId = 3,
    /// `CLOCK_MONOTONIC_RAW`.
    MonotonicRaw = 4,
    /// `CLOCK_REALTIME_COARSE`.
    RealtimeCoarse = 5,
    /// `CLOCK_MONOTONIC_COARSE`.
    MonotonicCoarse = 6,
    /// `CLOCK_BOOTTIME`.
    BootTime = 7,
    /// `CLOCK_REALTIME_ALARM`.
    RealtimeAlarm = 8,
    /// `CLOCK_BOOTTIME_ALARM`.
    BootTimeAlarm = 9,
    /// `CLOCK_TAI`.
    Tai = 11,
}

impl ClockId {
    /// Decodes a raw Linux `clockid_t` value.
    #[must_use]
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Realtime),
            1 => Some(Self::Monotonic),
            2 => Some(Self::ProcessCpuTimeId),
            3 => Some(Self::ThreadCpuTimeId),
            4 => Some(Self::MonotonicRaw),
            5 => Some(Self::RealtimeCoarse),
            6 => Some(Self::MonotonicCoarse),
            7 => Some(Self::BootTime),
            8 => Some(Self::RealtimeAlarm),
            9 => Some(Self::BootTimeAlarm),
            11 => Some(Self::Tai),
            _ => None,
        }
    }
}

impl TryFrom<i32> for ClockId {
    type Error = ();

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        Self::from_i32(value).ok_or(())
    }
}

/// Clock domain backing a POSIX timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosixTimerClock {
    /// `CLOCK_REALTIME` / `CLOCK_REALTIME_ALARM`.
    Realtime,
    /// `CLOCK_MONOTONIC` / `CLOCK_BOOTTIME` / `CLOCK_BOOTTIME_ALARM`.
    Monotonic,
}

impl PosixTimerClock {
    /// Maps a validated [`ClockId`] to its timer clock domain, or `None` if unsupported.
    #[must_use]
    pub const fn from_clock_id(id: ClockId) -> Option<Self> {
        match id {
            ClockId::Realtime | ClockId::RealtimeAlarm => Some(Self::Realtime),
            ClockId::Monotonic | ClockId::BootTime | ClockId::BootTimeAlarm => {
                Some(Self::Monotonic)
            }
            _ => None,
        }
    }
}

impl TryFrom<i32> for PosixTimerClock {
    type Error = PosixTimerError;

    fn try_from(clockid: i32) -> Result<Self, Self::Error> {
        ClockId::try_from(clockid)
            .ok()
            .and_then(Self::from_clock_id)
            .ok_or(PosixTimerError::InvalidValue)
    }
}

/// Notification action fired when a POSIX timer expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosixNotify {
    /// Suppress notification (`SIGEV_NONE`).
    None,
    /// Deliver `signo` (1..=31) to the owning thread group (`SIGEV_SIGNAL`).
    Signal(i32),
    /// Deliver `signo` (1..=31) to thread `tid` in the same thread group (`SIGEV_THREAD_ID`).
    ThreadId {
        /// Linux 1-based signal number.
        signo: i32,
        /// Target thread ID.
        tid: i32,
    },
}

/// Decoded Linux LP64 `struct itimerspec` in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PosixTimerSpec {
    /// Repeat interval in nanoseconds (`0` for one-shot).
    pub interval_ns: u64,
    /// Initial expiration (relative or absolute) in nanoseconds (`0` disarms).
    pub value_ns: u64,
}

/// Converts `(tv_sec, tv_nsec)` to nanoseconds with bounds and overflow checking.
pub const fn timespec_to_nanos(tv_sec: i64, tv_nsec: i64) -> Result<u64, PosixTimerError> {
    if tv_sec < 0 || tv_nsec < 0 || tv_nsec >= NS_PER_SEC as i64 {
        return Err(PosixTimerError::InvalidValue);
    }
    let Some(sec_ns) = (tv_sec as u64).checked_mul(NS_PER_SEC) else {
        return Err(PosixTimerError::InvalidValue);
    };
    match sec_ns.checked_add(tv_nsec as u64) {
        Some(ns) => Ok(ns),
        None => Err(PosixTimerError::InvalidValue),
    }
}

/// Validates and decodes the 20-byte header of Linux LP64 `struct sigevent`.
pub const fn decode_sigevent(raw: &[u8]) -> Result<PosixNotify, PosixTimerError> {
    if raw.len() < SIGEVENT_HEADER_SIZE {
        return Err(PosixTimerError::InvalidValue);
    }
    let signo = i32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let notify = i32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let tid = i32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
    match notify {
        SIGEV_NONE => Ok(PosixNotify::None),
        SIGEV_SIGNAL => {
            if signo < 1 || signo > MAX_STD_SIGNO {
                Err(PosixTimerError::InvalidValue)
            } else {
                Ok(PosixNotify::Signal(signo))
            }
        }
        SIGEV_THREAD_ID => {
            if signo < 1 || signo > MAX_STD_SIGNO || tid <= 0 {
                Err(PosixTimerError::InvalidValue)
            } else {
                Ok(PosixNotify::ThreadId { signo, tid })
            }
        }
        _ => Err(PosixTimerError::InvalidValue),
    }
}

/// Decodes and validates a 32-byte Linux LP64 `struct itimerspec`.
pub const fn decode_itimerspec(raw: &[u8]) -> Result<PosixTimerSpec, PosixTimerError> {
    if raw.len() < ITIMERSPEC_SIZE {
        return Err(PosixTimerError::InvalidValue);
    }
    let int_sec = i64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let int_nsec = i64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let val_sec = i64::from_ne_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    let val_nsec = i64::from_ne_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ]);
    let interval_ns = match timespec_to_nanos(int_sec, int_nsec) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let value_ns = match timespec_to_nanos(val_sec, val_nsec) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if value_ns != 0 && validate_periodic_interval(Duration::from_nanos(interval_ns)).is_err() {
        return Err(PosixTimerError::InvalidValue);
    }
    Ok(PosixTimerSpec {
        interval_ns,
        value_ns,
    })
}

/// Encodes a [`PosixTimerSpec`] into 32-byte native-endian Linux LP64 `struct itimerspec`.
#[must_use]
pub const fn encode_itimerspec(spec: PosixTimerSpec) -> [u8; ITIMERSPEC_SIZE] {
    let is = (spec.interval_ns / NS_PER_SEC).to_ne_bytes();
    let in_ = (spec.interval_ns % NS_PER_SEC).to_ne_bytes();
    let vs = (spec.value_ns / NS_PER_SEC).to_ne_bytes();
    let vn = (spec.value_ns % NS_PER_SEC).to_ne_bytes();
    [
        is[0], is[1], is[2], is[3], is[4], is[5], is[6], is[7], in_[0], in_[1], in_[2], in_[3],
        in_[4], in_[5], in_[6], in_[7], vs[0], vs[1], vs[2], vs[3], vs[4], vs[5], vs[6], vs[7],
        vn[0], vn[1], vn[2], vn[3], vn[4], vn[5], vn[6], vn[7],
    ]
}

/// Decodes and validates a 32-byte Linux LP64 `struct itimerspec` as a
/// `(interval, value)` [`Duration`] pair without `u64` nanosecond overflow.
///
/// Handles `TIME_T_MAX` (`tv_sec == i64::MAX`, `0 <= tv_nsec < 1_000_000_000`)
/// while preserving negative/out-of-range rejection and the `CWE-835`
/// sub-microsecond periodic interval guard.
pub const fn decode_duration_pair(raw: &[u8]) -> Result<(Duration, Duration), PosixTimerError> {
    if raw.len() < ITIMERSPEC_SIZE {
        return Err(PosixTimerError::InvalidValue);
    }
    let int_sec = i64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let int_nsec = i64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let val_sec = i64::from_ne_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    let val_nsec = i64::from_ne_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ]);
    if int_sec < 0
        || int_nsec < 0
        || int_nsec >= NS_PER_SEC as i64
        || val_sec < 0
        || val_nsec < 0
        || val_nsec >= NS_PER_SEC as i64
    {
        return Err(PosixTimerError::InvalidValue);
    }
    let interval = Duration::new(int_sec as u64, int_nsec as u32);
    let value = Duration::new(val_sec as u64, val_nsec as u32);
    if !value.is_zero() {
        match validate_periodic_interval(interval) {
            Ok(_) => {}
            Err(_) => return Err(PosixTimerError::InvalidValue),
        }
    }
    Ok((interval, value))
}

/// Encodes a `(interval, value)` [`Duration`] pair into 32-byte Linux LP64 `struct itimerspec`.
///
/// Encodes `(secs, subsec_nanos)` directly without multiplying into `u64`
/// nanoseconds, clamping `tv_sec` at `i64::MAX` (`TIME_T_MAX`).
#[must_use]
pub const fn encode_duration_pair(interval: Duration, value: Duration) -> [u8; ITIMERSPEC_SIZE] {
    let i_sec = interval.as_secs();
    let v_sec = value.as_secs();
    let is = (if i_sec > i64::MAX as u64 {
        i64::MAX as u64
    } else {
        i_sec
    })
    .to_ne_bytes();
    let in_ = (interval.subsec_nanos() as u64).to_ne_bytes();
    let vs = (if v_sec > i64::MAX as u64 {
        i64::MAX as u64
    } else {
        v_sec
    })
    .to_ne_bytes();
    let vn = (value.subsec_nanos() as u64).to_ne_bytes();
    [
        is[0], is[1], is[2], is[3], is[4], is[5], is[6], is[7], in_[0], in_[1], in_[2], in_[3],
        in_[4], in_[5], in_[6], in_[7], vs[0], vs[1], vs[2], vs[3], vs[4], vs[5], vs[6], vs[7],
        vn[0], vn[1], vn[2], vn[3], vn[4], vn[5], vn[6], vn[7],
    ]
}

/// Result of arming or disarming a POSIX timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArmedTimerOutcome {
    /// Previous remaining/interval specification.
    pub old_spec: PosixTimerSpec,
    /// Clock domain of the timer.
    pub clock: PosixTimerClock,
    /// Delay from `now_ns` until the next expiration (`None` if disarmed).
    pub delay_ns: Option<u64>,
    /// Monotonic generation token guarding stale IRQ callbacks.
    pub generation: u32,
}

/// Result of processing a POSIX timer expiration callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiredTimerOutcome {
    /// Notification to deliver.
    pub notify: PosixNotify,
    /// Clock domain of the timer.
    pub clock: PosixTimerClock,
    /// Relative delay to the next periodic firing, or `None` if one-shot.
    pub next_delay_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
struct PosixTimerSlot {
    active: bool,
    armed: bool,
    clock: PosixTimerClock,
    notify: PosixNotify,
    generation: u32,
    interval_ns: u64,
    next_ns: u64,
    overrun: u32,
}

impl PosixTimerSlot {
    const EMPTY: Self = Self {
        active: false,
        armed: false,
        clock: PosixTimerClock::Monotonic,
        notify: PosixNotify::None,
        generation: 0,
        interval_ns: 0,
        next_ns: 0,
        overrun: 0,
    };

    const fn remaining(&self, now_ns: u64) -> PosixTimerSpec {
        if !self.armed {
            return PosixTimerSpec {
                interval_ns: 0,
                value_ns: 0,
            };
        }
        PosixTimerSpec {
            interval_ns: self.interval_ns,
            value_ns: self.next_ns.saturating_sub(now_ns),
        }
    }
}

/// Fixed-capacity per-task POSIX timer table (`Copy`, `#![no_std]`, zero heap).
#[derive(Clone, Copy, Debug)]
pub struct PosixTimerTable {
    slots: [PosixTimerSlot; MAX_POSIX_TIMERS],
}

impl Default for PosixTimerTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PosixTimerTable {
    /// Creates an empty POSIX timer table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [PosixTimerSlot::EMPTY; MAX_POSIX_TIMERS],
        }
    }

    fn slot_index(timerid: i32) -> Result<usize, PosixTimerError> {
        if timerid < 0 || (timerid as usize) >= MAX_POSIX_TIMERS {
            return Err(PosixTimerError::InvalidValue);
        }
        Ok(timerid as usize)
    }

    /// Allocates a new timer slot and returns its `timerid`.
    pub fn create(
        &mut self,
        clock: PosixTimerClock,
        notify: PosixNotify,
    ) -> Result<i32, PosixTimerError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.active {
                let generation = slot.generation.wrapping_add(1);
                *slot = PosixTimerSlot {
                    active: true,
                    armed: false,
                    clock,
                    notify,
                    generation,
                    interval_ns: 0,
                    next_ns: 0,
                    overrun: 0,
                };
                return Ok(idx as i32);
            }
        }
        Err(PosixTimerError::Again)
    }

    /// Looks up the clock domain for an active timer.
    pub fn clock_of(&self, timerid: i32) -> Result<PosixTimerClock, PosixTimerError> {
        let idx = Self::slot_index(timerid)?;
        let slot = &self.slots[idx];
        if !slot.active {
            return Err(PosixTimerError::InvalidValue);
        }
        Ok(slot.clock)
    }

    /// Arms, re-arms, or disarms `timerid` relative to `now_ns` on the timer's clock.
    pub fn arm(
        &mut self,
        timerid: i32,
        flags: i32,
        spec: PosixTimerSpec,
        now_ns: u64,
    ) -> Result<ArmedTimerOutcome, PosixTimerError> {
        let idx = Self::slot_index(timerid)?;
        let slot = &mut self.slots[idx];
        if !slot.active {
            return Err(PosixTimerError::InvalidValue);
        }
        let old_spec = slot.remaining(now_ns);
        slot.generation = slot.generation.wrapping_add(1);
        slot.overrun = 0;
        let delay_ns = if spec.value_ns == 0 {
            slot.armed = false;
            slot.interval_ns = 0;
            slot.next_ns = 0;
            None
        } else {
            let target = if (flags & TIMER_ABSTIME) != 0 {
                spec.value_ns
            } else {
                now_ns.saturating_add(spec.value_ns)
            };
            slot.armed = true;
            slot.interval_ns = spec.interval_ns;
            slot.next_ns = target;
            Some(target.saturating_sub(now_ns))
        };
        Ok(ArmedTimerOutcome {
            old_spec,
            clock: slot.clock,
            delay_ns,
            generation: slot.generation,
        })
    }

    /// Returns the remaining time and repeat interval for an active timer.
    pub fn gettime(&self, timerid: i32, now_ns: u64) -> Result<PosixTimerSpec, PosixTimerError> {
        let idx = Self::slot_index(timerid)?;
        let slot = &self.slots[idx];
        if !slot.active {
            return Err(PosixTimerError::InvalidValue);
        }
        Ok(slot.remaining(now_ns))
    }

    /// Returns the overrun count for the most recent firing, clamped to `i32::MAX`.
    pub fn getoverrun(&self, timerid: i32) -> Result<i32, PosixTimerError> {
        let idx = Self::slot_index(timerid)?;
        let slot = &self.slots[idx];
        if !slot.active {
            return Err(PosixTimerError::InvalidValue);
        }
        Ok(slot.overrun.min(i32::MAX as u32) as i32)
    }

    /// Deletes an active timer slot, invalidates its generation, and returns
    /// its packed `(timerid, gen24)` token if it was armed.
    pub fn delete(&mut self, timerid: i32) -> Result<Option<u32>, PosixTimerError> {
        let idx = Self::slot_index(timerid)?;
        let slot = &mut self.slots[idx];
        if !slot.active {
            return Err(PosixTimerError::InvalidValue);
        }
        let tok = slot
            .armed
            .then(|| pack_timer_token(idx as u32, slot.generation & 0x00ff_ffff));
        let next_gen = slot.generation.wrapping_add(1);
        *slot = PosixTimerSlot {
            generation: next_gen,
            ..PosixTimerSlot::EMPTY
        };
        Ok(tok)
    }

    /// Handles a timer callback identified by `(timerid, gen24)` against `now_ns`.
    /// Returns `None` if the callback is stale, deleted, or disarmed.
    pub fn fire(&mut self, timerid: i32, gen24: u32, now_ns: u64) -> Option<FiredTimerOutcome> {
        let idx = Self::slot_index(timerid).ok()?;
        let slot = &mut self.slots[idx];
        if !slot.active || !slot.armed || !token_gen_matches(slot.generation, gen24) {
            return None;
        }
        let notify = slot.notify;
        let clock = slot.clock;
        let next_delay_ns = if slot.interval_ns > 0 {
            let candidate = slot.next_ns.saturating_add(slot.interval_ns);
            let next = if candidate <= now_ns {
                let missed = (now_ns - slot.next_ns) / slot.interval_ns;
                slot.overrun = missed.min(i32::MAX as u64) as u32;
                now_ns.saturating_add(slot.interval_ns)
            } else {
                slot.overrun = 0;
                candidate
            };
            slot.next_ns = next;
            Some(next.saturating_sub(now_ns))
        } else {
            slot.armed = false;
            slot.interval_ns = 0;
            slot.next_ns = 0;
            slot.overrun = 0;
            None
        };
        Some(FiredTimerOutcome {
            notify,
            clock,
            next_delay_ns,
        })
    }

    /// Clears all slots and returns packed `(timerid, gen24)` tokens of timers that were armed.
    pub fn clear_all(&mut self) -> [Option<u32>; MAX_POSIX_TIMERS] {
        let mut armed = [None; MAX_POSIX_TIMERS];
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.active && slot.armed {
                armed[idx] = Some(pack_timer_token(idx as u32, slot.generation & 0x00ff_ffff));
            }
            let next_gen = slot.generation.wrapping_add(1);
            *slot = PosixTimerSlot {
                generation: next_gen,
                ..PosixTimerSlot::EMPTY
            };
        }
        armed
    }
}

/// Packs `timerid` (low 8 bits) and `gen` (upper 24 bits) for `TimerNamespace::Timer`.
#[must_use]
pub const fn pack_timer_token(timerid: u32, generation: u32) -> u32 {
    (generation << 8) | (timerid & 0xff)
}

/// Extracts `(timerid, gen24)` from a packed token.
#[must_use]
pub const fn unpack_timer_token(token: u32) -> (i32, u32) {
    ((token & 0xff) as i32, token >> 8)
}

/// Checks whether a 32-bit slot generation matches the 24-bit token generation.
#[must_use]
pub const fn token_gen_matches(slot_gen: u32, token_gen24: u32) -> bool {
    (slot_gen & 0x00ff_ffff) == token_gen24
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sigev(signo: i32, notify: i32, tid: i32) -> [u8; SIGEVENT_HEADER_SIZE] {
        let mut b = [0u8; SIGEVENT_HEADER_SIZE];
        b[8..12].copy_from_slice(&signo.to_ne_bytes());
        b[12..16].copy_from_slice(&notify.to_ne_bytes());
        b[16..20].copy_from_slice(&tid.to_ne_bytes());
        b
    }

    #[test]
    fn clock_and_sigevent_validation() {
        assert_eq!(
            PosixTimerClock::try_from(CLOCK_REALTIME),
            Ok(PosixTimerClock::Realtime)
        );
        assert_eq!(
            PosixTimerClock::try_from(CLOCK_MONOTONIC),
            Ok(PosixTimerClock::Monotonic)
        );
        assert_eq!(
            PosixTimerClock::try_from(CLOCK_BOOTTIME),
            Ok(PosixTimerClock::Monotonic)
        );
        assert_eq!(
            PosixTimerClock::try_from(2),
            Err(PosixTimerError::InvalidValue)
        );

        assert_eq!(
            decode_sigevent(&[0u8; 19]),
            Err(PosixTimerError::InvalidValue)
        );
        assert_eq!(
            decode_sigevent(&mk_sigev(0, SIGEV_NONE, 0)),
            Ok(PosixNotify::None)
        );
        assert_eq!(
            decode_sigevent(&mk_sigev(SIGALRM_NUM, SIGEV_SIGNAL, 0)),
            Ok(PosixNotify::Signal(SIGALRM_NUM))
        );
        assert_eq!(
            decode_sigevent(&mk_sigev(0, SIGEV_SIGNAL, 0)),
            Err(PosixTimerError::InvalidValue)
        );
        assert_eq!(
            decode_sigevent(&mk_sigev(32, SIGEV_SIGNAL, 0)),
            Err(PosixTimerError::InvalidValue)
        );
        assert_eq!(
            decode_sigevent(&mk_sigev(SIGALRM_NUM, SIGEV_THREAD, 0)),
            Err(PosixTimerError::InvalidValue)
        );
        assert_eq!(
            decode_sigevent(&mk_sigev(SIGALRM_NUM, SIGEV_THREAD_ID, 42)),
            Ok(PosixNotify::ThreadId {
                signo: SIGALRM_NUM,
                tid: 42
            })
        );
        assert_eq!(
            decode_sigevent(&mk_sigev(SIGALRM_NUM, SIGEV_THREAD_ID, 0)),
            Err(PosixTimerError::InvalidValue)
        );
    }

    #[test]
    fn itimerspec_codec_and_bounds() {
        let spec = PosixTimerSpec {
            interval_ns: 2_500_000_000,
            value_ns: 1_250_000_123,
        };
        let raw = encode_itimerspec(spec);
        assert_eq!(decode_itimerspec(&raw), Ok(spec));
        assert_eq!(
            encode_duration_pair(
                Duration::from_nanos(spec.interval_ns),
                Duration::from_nanos(spec.value_ns)
            ),
            raw
        );
        assert_eq!(
            decode_itimerspec(&raw[..31]),
            Err(PosixTimerError::InvalidValue)
        );
        assert_eq!(timespec_to_nanos(-1, 0), Err(PosixTimerError::InvalidValue));
        assert_eq!(timespec_to_nanos(0, -1), Err(PosixTimerError::InvalidValue));
        assert_eq!(
            timespec_to_nanos(0, NS_PER_SEC as i64),
            Err(PosixTimerError::InvalidValue)
        );
        assert_eq!(
            timespec_to_nanos(i64::MAX, 0),
            Err(PosixTimerError::InvalidValue)
        );

        let mut storm = [0u8; ITIMERSPEC_SIZE];
        storm[8..16].copy_from_slice(&500i64.to_ne_bytes());
        storm[16..24].copy_from_slice(&1i64.to_ne_bytes());
        assert_eq!(
            decode_itimerspec(&storm),
            Err(PosixTimerError::InvalidValue)
        );
        assert_eq!(
            decode_duration_pair(&storm),
            Err(PosixTimerError::InvalidValue)
        );
    }

    #[test]
    fn duration_pair_handles_time_t_max_and_rejects_invalid() {
        let max_val = Duration::new(i64::MAX as u64, 0);
        let max_with_nsec = Duration::new(i64::MAX as u64, 999_999_999);
        let encoded = encode_duration_pair(Duration::ZERO, max_val);
        assert_eq!(
            decode_duration_pair(&encoded),
            Ok((Duration::ZERO, max_val))
        );
        let encoded_both = encode_duration_pair(max_val, max_with_nsec);
        assert_eq!(
            decode_duration_pair(&encoded_both),
            Ok((max_val, max_with_nsec))
        );
        assert_eq!(
            encode_duration_pair(Duration::ZERO, Duration::MAX),
            encode_duration_pair(Duration::ZERO, max_with_nsec)
        );
        assert_eq!(
            decode_duration_pair(&encoded[..31]),
            Err(PosixTimerError::InvalidValue)
        );

        let mut neg_sec = [0u8; ITIMERSPEC_SIZE];
        neg_sec[16..24].copy_from_slice(&(-1i64).to_ne_bytes());
        assert_eq!(
            decode_duration_pair(&neg_sec),
            Err(PosixTimerError::InvalidValue)
        );

        let mut neg_int_sec = [0u8; ITIMERSPEC_SIZE];
        neg_int_sec[0..8].copy_from_slice(&(-1i64).to_ne_bytes());
        assert_eq!(
            decode_duration_pair(&neg_int_sec),
            Err(PosixTimerError::InvalidValue)
        );

        let mut bad_nsec = [0u8; ITIMERSPEC_SIZE];
        bad_nsec[24..32].copy_from_slice(&(NS_PER_SEC as i64).to_ne_bytes());
        assert_eq!(
            decode_duration_pair(&bad_nsec),
            Err(PosixTimerError::InvalidValue)
        );

        let mut bad_int_nsec = [0u8; ITIMERSPEC_SIZE];
        bad_int_nsec[8..16].copy_from_slice(&(NS_PER_SEC as i64).to_ne_bytes());
        assert_eq!(
            decode_duration_pair(&bad_int_nsec),
            Err(PosixTimerError::InvalidValue)
        );
    }

    #[test]
    fn table_lifecycle_periodic_overrun_and_stale_gen() {
        let mut tbl = PosixTimerTable::new();
        let id = tbl
            .create(PosixTimerClock::Monotonic, PosixNotify::Signal(SIGALRM_NUM))
            .unwrap();
        let armed = tbl
            .arm(
                id,
                0,
                PosixTimerSpec {
                    interval_ns: 100_000,
                    value_ns: 500_000,
                },
                1_000_000,
            )
            .unwrap();
        assert_eq!(armed.old_spec, PosixTimerSpec::default());
        assert_eq!(armed.delay_ns, Some(500_000));
        assert_eq!(
            tbl.gettime(id, 1_200_000),
            Ok(PosixTimerSpec {
                interval_ns: 100_000,
                value_ns: 300_000
            })
        );

        let fired = tbl.fire(id, armed.generation, 1_850_000).unwrap();
        assert_eq!(fired.notify, PosixNotify::Signal(SIGALRM_NUM));
        assert_eq!(fired.next_delay_ns, Some(100_000));
        assert_eq!(tbl.getoverrun(id), Ok(3));

        let rearmed = tbl
            .arm(
                id,
                TIMER_ABSTIME,
                PosixTimerSpec {
                    interval_ns: 0,
                    value_ns: 1_900_000,
                },
                2_000_000,
            )
            .unwrap();
        assert_eq!(rearmed.delay_ns, Some(0));
        assert!(tbl.fire(id, armed.generation, 2_000_000).is_none());
        let once = tbl.fire(id, rearmed.generation, 2_000_000).unwrap();
        assert_eq!(once.next_delay_ns, None);
        assert_eq!(tbl.gettime(id, 2_000_000), Ok(PosixTimerSpec::default()));

        assert_eq!(tbl.delete(id), Ok(None));
        assert_eq!(tbl.delete(id), Err(PosixTimerError::InvalidValue));
        assert_eq!(tbl.gettime(id, 0), Err(PosixTimerError::InvalidValue));
    }

    #[test]
    fn table_capacity_and_clear_all() {
        let mut tbl = PosixTimerTable::new();
        for i in 0..MAX_POSIX_TIMERS {
            assert_eq!(
                tbl.create(PosixTimerClock::Realtime, PosixNotify::None),
                Ok(i as i32)
            );
        }
        assert_eq!(
            tbl.create(PosixTimerClock::Realtime, PosixNotify::None),
            Err(PosixTimerError::Again)
        );
        let _ = tbl
            .arm(
                3,
                0,
                PosixTimerSpec {
                    interval_ns: 0,
                    value_ns: 1_000_000,
                },
                0,
            )
            .unwrap();
        let armed = tbl.clear_all();
        assert_eq!(armed[3].map(unpack_timer_token), Some((3, 2)));
        assert_eq!(armed[0], None);
        assert_eq!(
            tbl.create(PosixTimerClock::Monotonic, PosixNotify::None),
            Ok(0)
        );
    }

    #[test]
    fn token_packing_roundtrip() {
        let tok = pack_timer_token(7, 0x00ab_cdef);
        let (id, gen24) = unpack_timer_token(tok);
        assert_eq!(id, 7);
        assert_eq!(gen24, 0x00ab_cdef);
        assert!(token_gen_matches(0x42ab_cdef, gen24));
        assert!(!token_gen_matches(0x00ab_cdee, gen24));
        let tid = make_timer_id(TimerNamespace::Timer, tok);
        assert_eq!(parse_timer_id(tid), (TimerNamespace::Timer, tok));
        assert_eq!(TimerNamespace::from(99), TimerNamespace::None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_decode_sigevent_validates_bounds() {
        let raw: [u8; SIGEVENT_HEADER_SIZE] = kani::any();
        match decode_sigevent(&raw) {
            Ok(PosixNotify::None) => {}
            Ok(PosixNotify::Signal(s)) => assert!(s >= 1 && s <= MAX_STD_SIGNO),
            Ok(PosixNotify::ThreadId { signo, tid }) => {
                assert!(signo >= 1 && signo <= MAX_STD_SIGNO);
                assert!(tid > 0);
            }
            Err(PosixTimerError::InvalidValue) => {}
            Err(PosixTimerError::Again) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_itimerspec_roundtrip_and_bounds() {
        let interval_ns: u64 = kani::any();
        let value_ns: u64 = kani::any();
        if interval_ns <= i64::MAX as u64 && value_ns <= i64::MAX as u64 {
            let spec = PosixTimerSpec {
                interval_ns,
                value_ns,
            };
            let raw = encode_itimerspec(spec);
            match decode_itimerspec(&raw) {
                Ok(decoded) => assert_eq!(decoded, spec),
                Err(PosixTimerError::InvalidValue) => {
                    assert!(value_ns != 0 && interval_ns > 0 && interval_ns < 1_000);
                }
                Err(PosixTimerError::Again) => unreachable!(),
            }
        }
    }

    #[kani::proof]
    fn kani_posix_timer_table_rejects_stale_and_oob() {
        let mut tbl = PosixTimerTable::new();
        let oob: i32 = kani::any();
        if oob < 0 || oob >= MAX_POSIX_TIMERS as i32 {
            assert_eq!(tbl.gettime(oob, 0), Err(PosixTimerError::InvalidValue));
            assert_eq!(tbl.delete(oob), Err(PosixTimerError::InvalidValue));
            assert!(tbl.fire(oob, 0, 0).is_none());
        }
        let id = tbl
            .create(PosixTimerClock::Monotonic, PosixNotify::Signal(SIGALRM_NUM))
            .unwrap();
        let a1 = tbl
            .arm(
                id,
                0,
                PosixTimerSpec {
                    interval_ns: 0,
                    value_ns: 5_000,
                },
                100,
            )
            .unwrap();
        let a2 = tbl
            .arm(
                id,
                0,
                PosixTimerSpec {
                    interval_ns: 0,
                    value_ns: 9_000,
                },
                100,
            )
            .unwrap();
        assert_ne!(a1.generation, a2.generation);
        assert!(tbl.fire(id, a1.generation, 10_000).is_none());
        assert!(tbl.fire(id, a2.generation, 10_000).is_some());
    }
}
