//! Pure-safe Linux `wait4(2)` / `waitid(2)` flag validation, event filtering,
//! `wstatus` word encoding, and `SIGCHLD` `si_code` / `si_status` encoding.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::{Flags, bitflags};

bitflags! {
    /// Option flags accepted by `wait4(2)` and `waitid(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WaitFlags: u32 {
        /// Return immediately if no child has changed state.
        const WNOHANG    = 0x0000_0001;
        /// Report stopped children (`WUNTRACED`).
        const WSTOPPED   = 0x0000_0002;
        /// Report exited children.
        const WEXITED    = 0x0000_0004;
        /// Report continued children.
        const WCONTINUED = 0x0000_0008;
        /// Leave the child in a waitable state.
        const WNOWAIT    = 0x0100_0000;
        /// Do not wait on children of other threads in this thread group.
        const WNOTHREAD  = 0x2000_0000;
        /// Wait on all children regardless of type.
        const WALL       = 0x4000_0000;
        /// Wait only on clone children.
        const WCLONE     = 0x8000_0000;
    }
}

/// `siginfo_t::si_code` for a child that exited normally.
pub const CLD_EXITED: i32 = 1;
/// `siginfo_t::si_code` for a child killed by a signal.
pub const CLD_KILLED: i32 = 2;
/// `siginfo_t::si_code` for a child terminated with a core dump.
pub const CLD_DUMPED: i32 = 3;
/// `siginfo_t::si_code` for a child stopped by a signal.
pub const CLD_STOPPED: i32 = 4;
/// `siginfo_t::si_code` for a traced child that trapped.
pub const CLD_TRAPPED: i32 = 5;
/// `siginfo_t::si_code` for a child resumed by `SIGCONT`.
pub const CLD_CONTINUED: i32 = 6;

/// `idtype` selector for `waitid(2)`.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum IdType {
    /// Wait for any child.
    P_ALL = 0,
    /// Wait for the child matching `id`.
    P_PID = 1,
    /// Wait for any child in process group `id`.
    P_PGID = 2,
    /// Wait for the child referenced by pidfd `id`.
    P_PIDFD = 3,
}

/// Error returned by wait argument validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitError {
    /// Invalid `idtype` or option flags (`EINVAL`).
    InvalidValue,
}

impl TryFrom<i32> for IdType {
    type Error = WaitError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::P_ALL),
            1 => Ok(Self::P_PID),
            2 => Ok(Self::P_PGID),
            3 => Ok(Self::P_PIDFD),
            _ => Err(WaitError::InvalidValue),
        }
    }
}

/// Validates `wait4(2)` flags and implicitly sets [`WaitFlags::WEXITED`].
pub fn validate_wait4_flags(raw: u32) -> Result<WaitFlags, WaitError> {
    let mut flags = WaitFlags::from_bits_retain(raw);
    if flags.contains_unknown_bits() {
        return Err(WaitError::InvalidValue);
    }
    let allowed = WaitFlags::WNOHANG
        | WaitFlags::WSTOPPED
        | WaitFlags::WCONTINUED
        | WaitFlags::WNOTHREAD
        | WaitFlags::WCLONE
        | WaitFlags::WALL;
    if !flags.difference(allowed).is_empty() {
        return Err(WaitError::InvalidValue);
    }
    flags.insert(WaitFlags::WEXITED);
    Ok(flags)
}

/// Validates `waitid(2)` option flags.
pub fn validate_waitid_flags(raw: u32) -> Result<WaitFlags, WaitError> {
    let flags = WaitFlags::from_bits_retain(raw);
    if flags.contains_unknown_bits() {
        return Err(WaitError::InvalidValue);
    }
    let allowed = WaitFlags::WNOHANG
        | WaitFlags::WSTOPPED
        | WaitFlags::WCONTINUED
        | WaitFlags::WEXITED
        | WaitFlags::WNOWAIT;
    if !flags.difference(allowed).is_empty() {
        return Err(WaitError::InvalidValue);
    }
    Ok(flags)
}

/// Kind of child state transition for flag matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildEventKind {
    /// Normal exit or signal termination.
    Exited,
    /// Group stop.
    Stopped,
    /// Continued via `SIGCONT`.
    Continued,
}

/// Returns `true` if `kind` matches the caller's [`WaitFlags`].
#[must_use]
pub const fn event_matches_wait_flags(kind: ChildEventKind, flags: WaitFlags) -> bool {
    match kind {
        ChildEventKind::Exited => flags.contains(WaitFlags::WEXITED),
        ChildEventKind::Stopped => flags.contains(WaitFlags::WSTOPPED),
        ChildEventKind::Continued => flags.contains(WaitFlags::WCONTINUED),
    }
}

/// Encodes a POSIX `wait4(2)` `wstatus` word for a normal exit code.
#[must_use]
pub const fn status_normal_exit(code: u32) -> i32 {
    (code as i32 & 0xff) << 8
}

/// Encodes a POSIX `wait4(2)` `wstatus` word for a signal termination.
#[must_use]
pub const fn status_signal_exit(signal_num: i32, core: bool) -> i32 {
    signal_num | if core { 0x80 } else { 0x0 }
}

/// Encodes a POSIX `wait4(2)` `wstatus` word for a group stop.
#[must_use]
pub const fn status_stop(signal_num: i32) -> i32 {
    (signal_num << 8) | 0x7f
}

/// Encodes a POSIX `wait4(2)` `wstatus` word for a ptrace trap.
#[must_use]
pub const fn status_ptrace(signal_num: i32, mask: i32) -> i32 {
    (signal_num << 8) | 0x7f | (mask << 8)
}

/// Encodes a POSIX `wait4(2)` `wstatus` word for `SIGCONT`.
#[must_use]
pub const fn status_continued() -> i32 {
    0xffff
}

/// Encodes `(si_code, si_status)` for `waitid(2)` normal exit.
#[must_use]
pub const fn siginfo_normal_exit(code: u32) -> (i32, i32) {
    (CLD_EXITED, code as i32)
}

/// Maximum valid POSIX/Linux signal number encoded in `wait4` `wstatus`.
pub const MAX_WAIT_SIGNAL: i32 = 64;

/// Poisoned PID/PGID/PIDFD identifier rejected in `waitid` selector validation.
pub const WAIT_POISON_ID: u32 = u32::MAX;

/// Checked `wait4(2)` signal-termination `wstatus` encoder rejecting out-of-range signals.
pub const fn checked_status_signal_exit(signal_num: i32, core: bool) -> Result<i32, WaitError> {
    if signal_num < 1 || signal_num > MAX_WAIT_SIGNAL {
        return Err(WaitError::InvalidValue);
    }
    Ok(signal_num | if core { 0x80 } else { 0x0 })
}

/// Checked `wait4(2)` group-stop `wstatus` encoder rejecting out-of-range signals.
pub const fn checked_status_stop(signal_num: i32) -> Result<i32, WaitError> {
    if signal_num < 1 || signal_num > MAX_WAIT_SIGNAL {
        return Err(WaitError::InvalidValue);
    }
    Ok((signal_num << 8) | 0x7f)
}

/// Validates a full `waitid(2)` selector tuple (`idtype`, `id`, `options`),
/// requiring at least one event flag (`WEXITED | WSTOPPED | WCONTINUED`) and
/// rejecting `WAIT_POISON_ID` on targeted selectors.
pub fn validate_waitid_selector(
    idtype: i32,
    id: u32,
    raw_flags: u32,
) -> Result<(IdType, WaitFlags), WaitError> {
    let kind = IdType::try_from(idtype)?;
    let flags = validate_waitid_flags(raw_flags)?;
    let event_mask = WaitFlags::WEXITED | WaitFlags::WSTOPPED | WaitFlags::WCONTINUED;
    if !flags.intersects(event_mask) {
        return Err(WaitError::InvalidValue);
    }
    if !matches!(kind, IdType::P_ALL) && id == WAIT_POISON_ID {
        return Err(WaitError::InvalidValue);
    }
    Ok((kind, flags))
}

/// Encodes `(si_code, si_status)` for `waitid(2)` signal termination.
#[must_use]
pub const fn siginfo_signal_exit(signal_num: i32, core: bool) -> (i32, i32) {
    (if core { CLD_DUMPED } else { CLD_KILLED }, signal_num)
}

/// Accumulated user and system CPU ticks for POSIX `rusage` accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTicks {
    /// User-space CPU ticks.
    pub utime: u64,
    /// Kernel-space CPU ticks.
    pub stime: u64,
}

impl CpuTicks {
    /// Zero CPU ticks.
    pub const ZERO: Self = Self { utime: 0, stime: 0 };

    /// Creates a CPU tick pair from user and system tick counts.
    #[must_use]
    pub const fn new(utime: u64, stime: u64) -> Self {
        Self { utime, stime }
    }

    /// Returns the saturating component-wise sum of two CPU tick pairs.
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            utime: self.utime.saturating_add(other.utime),
            stime: self.stime.saturating_add(other.stime),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_flags_and_idtype_validation() {
        let f4 =
            validate_wait4_flags(WaitFlags::WNOHANG.bits() | WaitFlags::WSTOPPED.bits()).unwrap();
        assert!(f4.contains(WaitFlags::WEXITED));
        assert!(f4.contains(WaitFlags::WNOHANG));
        assert!(f4.contains(WaitFlags::WSTOPPED));
        assert_eq!(
            validate_wait4_flags(WaitFlags::WEXITED.bits()),
            Err(WaitError::InvalidValue)
        );
        assert_eq!(
            validate_wait4_flags(WaitFlags::WNOWAIT.bits()),
            Err(WaitError::InvalidValue)
        );
        assert_eq!(validate_wait4_flags(0x100), Err(WaitError::InvalidValue));

        let fid = validate_waitid_flags(
            WaitFlags::WEXITED.bits() | WaitFlags::WNOWAIT.bits() | WaitFlags::WNOHANG.bits(),
        )
        .unwrap();
        assert!(fid.contains(WaitFlags::WNOWAIT));
        assert_eq!(
            validate_waitid_flags(WaitFlags::WALL.bits()),
            Err(WaitError::InvalidValue)
        );
        assert_eq!(IdType::try_from(0), Ok(IdType::P_ALL));
        assert_eq!(IdType::try_from(3), Ok(IdType::P_PIDFD));
        assert_eq!(IdType::try_from(4), Err(WaitError::InvalidValue));
    }

    #[test]
    fn event_matching_and_status_encoding() {
        let flags = WaitFlags::WEXITED | WaitFlags::WCONTINUED;
        assert!(event_matches_wait_flags(ChildEventKind::Exited, flags));
        assert!(!event_matches_wait_flags(ChildEventKind::Stopped, flags));
        assert!(event_matches_wait_flags(ChildEventKind::Continued, flags));

        assert_eq!(status_normal_exit(42), 42 << 8);
        assert_eq!(status_normal_exit(0x123), 0x23 << 8);
        assert_eq!(status_signal_exit(9, false), 9);
        assert_eq!(status_signal_exit(11, true), 11 | 0x80);
        assert_eq!(status_stop(19), (19 << 8) | 0x7f);
        assert_eq!(status_ptrace(5, 0x02_00), (5 << 8) | 0x7f | (0x02_00 << 8));
        assert_eq!(status_continued(), 0xffff);
        assert_eq!(siginfo_normal_exit(7), (CLD_EXITED, 7));
        assert_eq!(siginfo_signal_exit(11, true), (CLD_DUMPED, 11));
        assert_eq!(siginfo_signal_exit(15, false), (CLD_KILLED, 15));

        assert_eq!(checked_status_signal_exit(9, false), Ok(9));
        assert_eq!(
            checked_status_signal_exit(0, false),
            Err(WaitError::InvalidValue)
        );
        assert_eq!(
            checked_status_signal_exit(65, true),
            Err(WaitError::InvalidValue)
        );
        assert_eq!(checked_status_stop(19), Ok((19 << 8) | 0x7f));
        assert_eq!(checked_status_stop(-1), Err(WaitError::InvalidValue));
        assert!(validate_waitid_selector(1, 42, WaitFlags::WEXITED.bits()).is_ok());
        assert_eq!(
            validate_waitid_selector(1, 42, WaitFlags::WNOHANG.bits()),
            Err(WaitError::InvalidValue)
        );
        assert_eq!(
            validate_waitid_selector(1, WAIT_POISON_ID, WaitFlags::WEXITED.bits()),
            Err(WaitError::InvalidValue)
        );
    }

    #[test]
    fn cpu_ticks_saturating_add_and_zero() {
        assert_eq!(CpuTicks::ZERO, CpuTicks::default());
        let a = CpuTicks::new(12, 34);
        let b = CpuTicks::new(8, 6);
        assert_eq!(a.saturating_add(b), CpuTicks::new(20, 40));
        assert_eq!(a.saturating_add(CpuTicks::ZERO), a);
        let max = CpuTicks::new(u64::MAX, u64::MAX - 3);
        assert_eq!(
            max.saturating_add(CpuTicks::new(5, 10)),
            CpuTicks::new(u64::MAX, u64::MAX)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_cpu_ticks_saturating_add_monotonic() {
        let a = CpuTicks::new(kani::any(), kani::any());
        let b = CpuTicks::new(kani::any(), kani::any());
        let sum = a.saturating_add(b);
        assert!(sum.utime >= a.utime && sum.utime >= b.utime);
        assert!(sum.stime >= a.stime && sum.stime >= b.stime);
        assert_eq!(a.saturating_add(CpuTicks::ZERO), a);
    }

    #[kani::proof]
    fn kani_checked_wait_status_and_selector_fail_closed() {
        let sig: i32 = kani::any();
        let core: bool = kani::any();
        if checked_status_signal_exit(sig, core).is_ok() {
            assert!(sig >= 1 && sig <= MAX_WAIT_SIGNAL);
        }
        if checked_status_stop(sig).is_ok() {
            assert!(sig >= 1 && sig <= MAX_WAIT_SIGNAL);
        }
        let idtype: i32 = kani::any();
        let id: u32 = kani::any();
        let raw_flags: u32 = kani::any();
        if let Ok((kind, flags)) = validate_waitid_selector(idtype, id, raw_flags) {
            assert!(
                flags.intersects(WaitFlags::WEXITED | WaitFlags::WSTOPPED | WaitFlags::WCONTINUED)
            );
            if !matches!(kind, IdType::P_ALL) {
                assert!(id != WAIT_POISON_ID);
            }
        }
    }
}
