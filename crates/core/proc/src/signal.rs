//! Pure-safe Linux `rt_sigaction(2)` signal-number and action-mutation validation.

/// Maximum Linux standard + real-time signal number (`1..=64`).
pub const MAX_LINUX_SIGNALS: u32 = 64;
/// Uncatchable termination signal (`SIGKILL`).
pub const SIGKILL_NUM: u32 = 9;
/// Resume-if-stopped signal (`SIGCONT`).
pub const SIGCONT_NUM: u32 = 18;
/// Uncatchable stop signal (`SIGSTOP`).
pub const SIGSTOP_NUM: u32 = 19;

/// Error returned when validating an `rt_sigaction(2)` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigActionError {
    /// Invalid signal number, mismatched `sigsetsize`, or attempt to change
    /// `SIGKILL`/`SIGSTOP` (`EINVAL`).
    InvalidValue,
}

/// Validates an `rt_sigaction(2)` call and returns the 0-based index into a
/// 64-entry signal-action table (`0..64`).
///
/// Matches Linux `do_sigaction`:
/// - accepts signals `1..=64` (including NPTL/real-time signals `32..=64`),
/// - permits querying `SIGKILL` and `SIGSTOP` when `has_new_act` is `false`,
/// - rejects installing a new action (`has_new_act == true`) for `SIGKILL`/`SIGSTOP`,
/// - rejects mismatched `sigsetsize`.
pub const fn validate_rt_sigaction(
    sig: u32,
    has_new_act: bool,
    sigsetsize: usize,
    expected_sigsetsize: usize,
) -> Result<usize, SigActionError> {
    if sigsetsize != expected_sigsetsize {
        return Err(SigActionError::InvalidValue);
    }
    if sig < 1 || sig > MAX_LINUX_SIGNALS {
        return Err(SigActionError::InvalidValue);
    }
    if has_new_act && (sig == SIGKILL_NUM || sig == SIGSTOP_NUM) {
        return Err(SigActionError::InvalidValue);
    }
    Ok((sig - 1) as usize)
}

/// Bit position for `SIGKILL` (signal 9) in Linux `sigset_t`.
pub const SIGKILL_BIT: u64 = 1 << (SIGKILL_NUM - 1);
/// Bit position for `SIGSTOP` (signal 19) in Linux `sigset_t`.
pub const SIGSTOP_BIT: u64 = 1 << (SIGSTOP_NUM - 1);
/// Signals that can never be blocked or waited on (`SIGKILL | SIGSTOP`).
pub const UNMASKABLE_SIG_BITS: u64 = SIGKILL_BIT | SIGSTOP_BIT;
/// Signal bitmask supported by the kernel `SigId` representation (`1..=31`).
pub const SUPPORTED_SIG_BITS: u64 = (1u64 << 31) - 1;
/// Exclusive upper bound for `timespec.tv_nsec`.
pub const MAX_TIMESPEC_NSEC: u64 = 1_000_000_000;

/// Outcome of inspecting pending signals during `rt_sigtimedwait(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigWaitDecision {
    /// Dequeue the matching 1-based signal number (`1..=31`).
    Match(u32),
    /// An unblocked signal outside the wait set is pending (`-EINTR`).
    Interrupt,
    /// Neither a matching nor an interrupting signal is currently pending.
    Pending,
}

/// Returns `true` if `SIGKILL` is present in `pending_bits`.
///
/// `SIGKILL` can never be masked, caught, or consumed via `signalfd`, so any
/// killable or interruptible kernel wait must abort immediately when this
/// returns `true`.
#[must_use]
pub const fn has_pending_sigkill(pending_bits: u64) -> bool {
    (pending_bits & SIGKILL_BIT) != 0
}

/// Validates `sigsetsize` for `rt_sigtimedwait(2)`.
pub const fn validate_sigtimedwait_sigsetsize(
    sigsetsize: usize,
    expected_sigsetsize: usize,
) -> Result<(), SigActionError> {
    if sigsetsize != expected_sigsetsize {
        return Err(SigActionError::InvalidValue);
    }
    Ok(())
}

/// Strips `SIGKILL` and `SIGSTOP` from an `rt_sigtimedwait(2)` wait mask.
pub const fn sanitize_sigtimedwait_mask(bits: u64) -> u64 {
    bits & !UNMASKABLE_SIG_BITS
}

/// Validates an `rt_sigtimedwait(2)` `timespec` and returns its `Duration`.
pub const fn validate_sigtimedwait_timeout(
    tv_sec: i64,
    tv_nsec: u64,
) -> Result<core::time::Duration, SigActionError> {
    if tv_sec < 0 || tv_nsec >= MAX_TIMESPEC_NSEC {
        return Err(SigActionError::InvalidValue);
    }
    Ok(core::time::Duration::new(tv_sec as u64, tv_nsec as u32))
}

/// Classifies pending signals against an `rt_sigtimedwait(2)` wait set and the
/// caller's blocked signal mask.
///
/// Matches Linux `do_sigtimedwait`:
/// - `SIGKILL`/`SIGSTOP` are stripped from `wait_bits` and never treated as blocked.
/// - Matching pending signals take priority over interrupting signals.
/// - Only supported `1..=31` bits are returned in [`SigWaitDecision::Match`].
pub const fn classify_sigwait_outcome(
    pending_bits: u64,
    wait_bits: u64,
    blocked_bits: u64,
) -> SigWaitDecision {
    let wait_ok = sanitize_sigtimedwait_mask(wait_bits) & SUPPORTED_SIG_BITS;
    let matched = pending_bits & wait_ok;
    if matched != 0 {
        return SigWaitDecision::Match(matched.trailing_zeros() + 1);
    }
    let effective_blocked = (blocked_bits | wait_ok) & !UNMASKABLE_SIG_BITS;
    let interrupting = pending_bits & SUPPORTED_SIG_BITS & !effective_blocked;
    if interrupting != 0 {
        return SigWaitDecision::Interrupt;
    }
    SigWaitDecision::Pending
}

/// Validates a `kill(2)` signal number (`0` = probe only, `1..=64` = signal).
pub const fn validate_kill_sig(sig: u32) -> Result<u32, SigActionError> {
    if sig > MAX_LINUX_SIGNALS {
        return Err(SigActionError::InvalidValue);
    }
    Ok(sig)
}

/// Caller identity snapshot for POSIX `kill(2)` target selection and permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalSender {
    /// Caller thread group ID (`tgid`).
    pub tgid: u32,
    /// Caller process group ID (`pgid`).
    pub pgid: u32,
    /// Caller session ID (`sid`).
    pub sid: u32,
    /// Caller real UID.
    pub ruid: u32,
    /// Caller effective UID.
    pub euid: u32,
    /// Whether the caller holds `CAP_KILL`.
    pub has_cap_kill: bool,
}

impl SignalSender {
    /// Constructs a [`SignalSender`] snapshot from raw IDs and capability state.
    #[must_use]
    pub const fn new(
        tgid: u32,
        pgid: u32,
        sid: u32,
        ruid: u32,
        euid: u32,
        has_cap_kill: bool,
    ) -> Self {
        Self {
            tgid,
            pgid,
            sid,
            ruid,
            euid,
            has_cap_kill,
        }
    }
}

/// Target thread-group identity snapshot for POSIX `kill(2)` checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalTarget {
    /// Target thread group ID (`tgid`).
    pub tgid: u32,
    /// Target process group ID (`pgid`).
    pub pgid: u32,
    /// Target session ID (`sid`).
    pub sid: u32,
    /// Target real UID.
    pub ruid: u32,
    /// Target saved set-user-ID.
    pub suid: u32,
}

impl SignalTarget {
    /// Constructs a [`SignalTarget`] snapshot from raw IDs.
    #[must_use]
    pub const fn new(tgid: u32, pgid: u32, sid: u32, ruid: u32, suid: u32) -> Self {
        Self {
            tgid,
            pgid,
            sid,
            ruid,
            suid,
        }
    }
}

/// Outcome of a `kill(2)` sweep across matching target thread groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillOutcome {
    /// At least one permitted target matched (and was signaled if `sig != 0`).
    Ok,
    /// Matching targets existed, but the caller lacked permission for all of them.
    NotPermitted,
    /// No matching target thread groups existed.
    NoProcess,
}

/// Matches Linux `kill_something_info` target selection for `kill(pid, sig)`:
/// - `pid > 0`: matches `target.tgid == pid`.
/// - `pid == 0`: matches `target.pgid == sender.pgid`.
/// - `pid == -1`: matches every thread group except PID 1 and caller's own.
/// - `pid < -1`: matches `target.pgid == (-pid)` (rejecting `i32::MIN` overflow).
#[must_use]
pub const fn kill_target_matches(pid: i32, sender: SignalSender, target: SignalTarget) -> bool {
    if pid > 0 {
        target.tgid == pid as u32
    } else if pid == 0 {
        target.pgid == sender.pgid
    } else if pid == -1 {
        target.tgid > 1 && target.tgid != sender.tgid
    } else {
        match pid.checked_neg() {
            Some(pgid) => target.pgid == pgid as u32,
            None => false,
        }
    }
}

/// Enforces Linux/POSIX `check_kill_permission` rules:
/// - `CAP_KILL` or self-signal (`sender.tgid == target.tgid`) is permitted.
/// - Matching real/effective UID against target real/saved UID is permitted.
/// - `SIGCONT` is permitted within the same session (`sid`).
#[must_use]
pub const fn can_signal_target(sig: u32, sender: SignalSender, target: SignalTarget) -> bool {
    if sender.has_cap_kill || sender.tgid == target.tgid {
        return true;
    }
    if sender.euid == target.ruid
        || sender.euid == target.suid
        || sender.ruid == target.ruid
        || sender.ruid == target.suid
    {
        return true;
    }
    sig == SIGCONT_NUM && sender.sid == target.sid
}

/// Classifies the final POSIX `kill(2)` return status from match counts.
#[must_use]
pub const fn classify_kill_outcome(matched: usize, permitted: usize) -> KillOutcome {
    if permitted > 0 {
        KillOutcome::Ok
    } else if matched > 0 {
        KillOutcome::NotPermitted
    } else {
        KillOutcome::NoProcess
    }
}

/// Linux LP64 `SI_MAX_SIZE` for `siginfo_t` in bytes.
pub const SIGINFO_MAX_SIZE: usize = 128;
/// Linux `SI_QUEUE` code sent by `sigqueue(3)`.
pub const SI_QUEUE: i32 = -1;
/// Linux `SI_TKILL` code reserved for kernel/tkill origin.
pub const SI_TKILL: i32 = -6;

/// Error returned when validating an `rt_sigqueueinfo(2)` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigQueueError {
    /// Invalid signal number or malformed `siginfo_t` buffer (`EINVAL`).
    InvalidValue,
    /// Disallowed `si_code` spoofing attempt (`EPERM`).
    NotPermitted,
}

/// First three `i32` header fields of a Linux LP64 `siginfo_t` (`128` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigInfoHeader {
    /// Signal number (`offset 0..4`).
    pub si_signo: i32,
    /// Errno value (`offset 4..8`).
    pub si_errno: i32,
    /// Signal origin code (`offset 8..12`).
    pub si_code: i32,
}

/// Parses the 12-byte header from an exact 128-byte Linux LP64 `siginfo_t` buffer.
pub fn parse_siginfo_header(raw: &[u8]) -> Result<SigInfoHeader, SigQueueError> {
    if raw.len() != SIGINFO_MAX_SIZE {
        return Err(SigQueueError::InvalidValue);
    }
    let si_signo = i32::from_le_bytes(
        raw[0..4]
            .try_into()
            .map_err(|_| SigQueueError::InvalidValue)?,
    );
    let si_errno = i32::from_le_bytes(
        raw[4..8]
            .try_into()
            .map_err(|_| SigQueueError::InvalidValue)?,
    );
    let si_code = i32::from_le_bytes(
        raw[8..12]
            .try_into()
            .map_err(|_| SigQueueError::InvalidValue)?,
    );
    Ok(SigInfoHeader {
        si_signo,
        si_errno,
        si_code,
    })
}

/// Validates an `rt_sigqueueinfo(2)` signal number and `si_code` against Linux
/// anti-spoofing rules:
/// - rejects `sig > MAX_LINUX_SIGNALS` with `InvalidValue` (`EINVAL`),
/// - rejects `si_code == SI_TKILL` with `NotPermitted` (`EPERM`),
/// - rejects `si_code >= 0` when `target_tgid != current_tgid` with `NotPermitted` (`EPERM`).
pub const fn validate_rt_sigqueueinfo(
    sig: u32,
    target_tgid: u32,
    current_tgid: u32,
    si_code: i32,
) -> Result<(), SigQueueError> {
    if sig > MAX_LINUX_SIGNALS {
        return Err(SigQueueError::InvalidValue);
    }
    if si_code == SI_TKILL || (si_code >= 0 && target_tgid != current_tgid) {
        return Err(SigQueueError::NotPermitted);
    }
    Ok(())
}

/// Parses a 128-byte `siginfo_t` buffer and enforces [`validate_rt_sigqueueinfo`].
pub fn validate_rt_sigqueueinfo_bytes(
    sig: u32,
    target_tgid: u32,
    current_tgid: u32,
    raw: &[u8],
) -> Result<SigInfoHeader, SigQueueError> {
    let hdr = parse_siginfo_header(raw)?;
    validate_rt_sigqueueinfo(sig, target_tgid, current_tgid, hdr.si_code)?;
    Ok(hdr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_sigaction_validation_matches_linux() {
        assert_eq!(validate_rt_sigaction(SIGKILL_NUM, false, 8, 8), Ok(8));
        assert_eq!(validate_rt_sigaction(SIGSTOP_NUM, false, 8, 8), Ok(18));
        assert_eq!(
            validate_rt_sigaction(SIGKILL_NUM, true, 8, 8),
            Err(SigActionError::InvalidValue)
        );
        assert_eq!(
            validate_rt_sigaction(SIGSTOP_NUM, true, 8, 8),
            Err(SigActionError::InvalidValue)
        );
        assert_eq!(validate_rt_sigaction(1, true, 8, 8), Ok(0));
        assert_eq!(validate_rt_sigaction(32, true, 8, 8), Ok(31));
        assert_eq!(validate_rt_sigaction(64, true, 8, 8), Ok(63));
        assert_eq!(
            validate_rt_sigaction(0, false, 8, 8),
            Err(SigActionError::InvalidValue)
        );
        assert_eq!(
            validate_rt_sigaction(65, false, 8, 8),
            Err(SigActionError::InvalidValue)
        );
        assert_eq!(
            validate_rt_sigaction(15, false, 4, 8),
            Err(SigActionError::InvalidValue)
        );
    }

    #[test]
    fn rt_sigtimedwait_helpers_match_linux() {
        assert_eq!(validate_sigtimedwait_sigsetsize(8, 8), Ok(()));
        assert_eq!(
            validate_sigtimedwait_sigsetsize(4, 8),
            Err(SigActionError::InvalidValue)
        );
        assert_eq!(
            sanitize_sigtimedwait_mask(u64::MAX) & UNMASKABLE_SIG_BITS,
            0
        );
        assert_eq!(
            validate_sigtimedwait_timeout(0, 0),
            Ok(core::time::Duration::ZERO)
        );
        assert_eq!(
            validate_sigtimedwait_timeout(2, 999_999_999),
            Ok(core::time::Duration::new(2, 999_999_999))
        );
        assert_eq!(
            validate_sigtimedwait_timeout(-1, 0),
            Err(SigActionError::InvalidValue)
        );
        assert_eq!(
            validate_sigtimedwait_timeout(0, 1_000_000_000),
            Err(SigActionError::InvalidValue)
        );

        let sigterm = 1u64 << 14;
        let sigusr1 = 1u64 << 9;
        // Matching signal wins over blocked or interrupting signals.
        assert_eq!(
            classify_sigwait_outcome(sigterm | sigusr1, sigterm, sigterm),
            SigWaitDecision::Match(15)
        );
        // Unmasked non-matching signal interrupts.
        assert_eq!(
            classify_sigwait_outcome(sigusr1, sigterm, sigterm),
            SigWaitDecision::Interrupt
        );
        // Masked non-matching signal stays pending.
        assert_eq!(
            classify_sigwait_outcome(sigusr1, sigterm, sigterm | sigusr1),
            SigWaitDecision::Pending
        );
        // SIGKILL/SIGSTOP cannot be waited on or masked; they interrupt.
        assert_eq!(
            classify_sigwait_outcome(SIGKILL_BIT, SIGKILL_BIT, SIGKILL_BIT),
            SigWaitDecision::Interrupt
        );
        assert_eq!(
            classify_sigwait_outcome(SIGSTOP_BIT, SIGSTOP_BIT, SIGSTOP_BIT),
            SigWaitDecision::Interrupt
        );
        // Empty pending stays pending.
        assert_eq!(
            classify_sigwait_outcome(0, sigterm, 0),
            SigWaitDecision::Pending
        );
    }

    #[test]
    fn has_pending_sigkill_detects_only_sigkill_bit() {
        let sigterm = 1u64 << 14;
        assert!(!has_pending_sigkill(0));
        assert!(!has_pending_sigkill(sigterm));
        assert!(!has_pending_sigkill(SIGSTOP_BIT));
        assert!(has_pending_sigkill(SIGKILL_BIT));
        assert!(has_pending_sigkill(sigterm | SIGKILL_BIT));
    }

    #[test]
    fn kill_target_permission_and_outcome_match_linux() {
        assert_eq!(validate_kill_sig(0), Ok(0));
        assert_eq!(validate_kill_sig(SIGKILL_NUM), Ok(SIGKILL_NUM));
        assert_eq!(validate_kill_sig(64), Ok(64));
        assert_eq!(validate_kill_sig(65), Err(SigActionError::InvalidValue));

        let nixbld = SignalSender {
            tgid: 500,
            pgid: 500,
            sid: 100,
            ruid: 30001,
            euid: 30001,
            has_cap_kill: false,
        };
        let pid1 = SignalTarget {
            tgid: 1,
            pgid: 1,
            sid: 1,
            ruid: 0,
            suid: 0,
        };
        let self_tg = SignalTarget {
            tgid: 500,
            pgid: 500,
            sid: 100,
            ruid: 30001,
            suid: 30001,
        };
        let root_tg = SignalTarget {
            tgid: 400,
            pgid: 400,
            sid: 400,
            ruid: 0,
            suid: 0,
        };
        let sib_tg = SignalTarget {
            tgid: 501,
            pgid: 501,
            sid: 100,
            ruid: 30001,
            suid: 30001,
        };
        let other_sess_user = SignalTarget {
            tgid: 600,
            pgid: 600,
            sid: 100,
            ruid: 1000,
            suid: 1000,
        };

        // kill(-1, sig) skips PID 1 and caller's own thread group.
        assert!(!kill_target_matches(-1, nixbld, pid1));
        assert!(!kill_target_matches(-1, nixbld, self_tg));
        assert!(kill_target_matches(-1, nixbld, root_tg));
        assert!(kill_target_matches(-1, nixbld, sib_tg));
        // i32::MIN must not panic on negation.
        assert!(!kill_target_matches(i32::MIN, nixbld, root_tg));
        assert!(kill_target_matches(0, nixbld, self_tg));
        assert!(kill_target_matches(-501, nixbld, sib_tg));

        // Strict POSIX permission checks.
        assert!(!can_signal_target(SIGKILL_NUM, nixbld, root_tg));
        assert!(!can_signal_target(0, nixbld, root_tg));
        assert!(can_signal_target(SIGKILL_NUM, nixbld, sib_tg));
        assert!(can_signal_target(SIGCONT_NUM, nixbld, other_sess_user));
        assert!(!can_signal_target(SIGKILL_NUM, nixbld, other_sess_user));
        let root = SignalSender {
            ruid: 0,
            euid: 0,
            has_cap_kill: true,
            ..nixbld
        };
        assert!(can_signal_target(SIGKILL_NUM, root, root_tg));

        assert_eq!(classify_kill_outcome(0, 0), KillOutcome::NoProcess);
        assert_eq!(classify_kill_outcome(3, 0), KillOutcome::NotPermitted);
        assert_eq!(classify_kill_outcome(3, 1), KillOutcome::Ok);
    }

    #[test]
    fn rt_sigqueueinfo_validation_matches_linux() {
        let mut buf = [0u8; SIGINFO_MAX_SIZE];
        buf[0..4].copy_from_slice(&15i32.to_le_bytes());
        buf[4..8].copy_from_slice(&2i32.to_le_bytes());
        buf[8..12].copy_from_slice(&SI_QUEUE.to_le_bytes());
        assert_eq!(
            validate_rt_sigqueueinfo_bytes(15, 200, 100, &buf),
            Ok(SigInfoHeader {
                si_signo: 15,
                si_errno: 2,
                si_code: SI_QUEUE,
            })
        );
        // Probe signal 0 allowed for negative si_code != SI_TKILL.
        assert!(validate_rt_sigqueueinfo_bytes(0, 200, 100, &buf).is_ok());
        // Truncated or oversized buffer rejected.
        assert_eq!(
            parse_siginfo_header(&buf[..127]),
            Err(SigQueueError::InvalidValue)
        );
        assert_eq!(
            parse_siginfo_header(&[0u8; 129]),
            Err(SigQueueError::InvalidValue)
        );
        // Invalid signal rejected.
        assert_eq!(
            validate_rt_sigqueueinfo_bytes(65, 100, 100, &buf),
            Err(SigQueueError::InvalidValue)
        );
        // SI_TKILL rejected unconditionally (both self and cross-process).
        buf[8..12].copy_from_slice(&SI_TKILL.to_le_bytes());
        assert_eq!(
            validate_rt_sigqueueinfo_bytes(15, 100, 100, &buf),
            Err(SigQueueError::NotPermitted)
        );
        assert_eq!(
            validate_rt_sigqueueinfo_bytes(15, 200, 100, &buf),
            Err(SigQueueError::NotPermitted)
        );
        // Kernel si_code >= 0 rejected cross-process, permitted for self.
        buf[8..12].copy_from_slice(&0i32.to_le_bytes());
        assert_eq!(
            validate_rt_sigqueueinfo_bytes(15, 200, 100, &buf),
            Err(SigQueueError::NotPermitted)
        );
        assert!(validate_rt_sigqueueinfo_bytes(15, 100, 100, &buf).is_ok());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_sanitize_clears_unmaskable_signals() {
        let bits: u64 = kani::any();
        let clean = sanitize_sigtimedwait_mask(bits);
        assert!((clean & UNMASKABLE_SIG_BITS) == 0);
        assert!((clean & !UNMASKABLE_SIG_BITS) == clean);
    }

    #[kani::proof]
    fn kani_classify_sigwait_bounded_and_unmaskable() {
        let pending: u64 = kani::any();
        let wait: u64 = kani::any();
        let blocked: u64 = kani::any();
        match classify_sigwait_outcome(pending, wait, blocked) {
            SigWaitDecision::Match(sig) => {
                assert!(sig >= 1 && sig <= 31);
                assert!(sig != SIGKILL_NUM && sig != SIGSTOP_NUM);
            }
            SigWaitDecision::Interrupt | SigWaitDecision::Pending => {}
        }
    }

    #[kani::proof]
    fn kani_validate_timeout_range() {
        let sec: i64 = kani::any();
        let nsec: u64 = kani::any();
        match validate_sigtimedwait_timeout(sec, nsec) {
            Ok(d) => {
                assert!(sec >= 0 && nsec < MAX_TIMESPEC_NSEC);
                assert!(d.as_secs() == sec as u64 && d.subsec_nanos() as u64 == nsec);
            }
            Err(SigActionError::InvalidValue) => {
                assert!(sec < 0 || nsec >= MAX_TIMESPEC_NSEC);
            }
        }
    }

    #[kani::proof]
    fn kani_kill_neg1_never_targets_init_or_self_and_enforces_uids() {
        let sender = SignalSender {
            tgid: kani::any(),
            pgid: kani::any(),
            sid: kani::any(),
            ruid: kani::any(),
            euid: kani::any(),
            has_cap_kill: kani::any(),
        };
        let target = SignalTarget {
            tgid: kani::any(),
            pgid: kani::any(),
            sid: kani::any(),
            ruid: kani::any(),
            suid: kani::any(),
        };
        let sig: u32 = kani::any();
        if kill_target_matches(-1, sender, target) {
            assert!(target.tgid > 1 && target.tgid != sender.tgid);
        }
        if can_signal_target(sig, sender, target)
            && !sender.has_cap_kill
            && sender.tgid != target.tgid
        {
            assert!(
                sender.euid == target.ruid
                    || sender.euid == target.suid
                    || sender.ruid == target.ruid
                    || sender.ruid == target.suid
                    || (sig == SIGCONT_NUM && sender.sid == target.sid)
            );
        }
        // i32::MIN must never match or panic.
        assert!(!kill_target_matches(i32::MIN, sender, target));
    }

    #[kani::proof]
    fn kani_classify_kill_outcome_total() {
        let matched: usize = kani::any();
        let permitted: usize = kani::any();
        match classify_kill_outcome(matched, permitted) {
            KillOutcome::Ok => {
                assert!(permitted > 0);
            }
            KillOutcome::NotPermitted => {
                assert!(permitted == 0 && matched > 0);
            }
            KillOutcome::NoProcess => {
                assert!(permitted == 0 && matched == 0);
            }
        }
    }

    #[kani::proof]
    fn kani_validate_rt_sigqueueinfo_rules() {
        let sig: u32 = kani::any();
        let target_tgid: u32 = kani::any();
        let current_tgid: u32 = kani::any();
        let si_code: i32 = kani::any();
        match validate_rt_sigqueueinfo(sig, target_tgid, current_tgid, si_code) {
            Ok(()) => {
                assert!(sig <= MAX_LINUX_SIGNALS);
                assert!(si_code != SI_TKILL);
                assert!(si_code < 0 || target_tgid == current_tgid);
            }
            Err(SigQueueError::InvalidValue) => {
                assert!(sig > MAX_LINUX_SIGNALS);
            }
            Err(SigQueueError::NotPermitted) => {
                assert!(sig <= MAX_LINUX_SIGNALS);
                assert!(si_code == SI_TKILL || (si_code >= 0 && target_tgid != current_tgid));
            }
        }
    }

    #[kani::proof]
    fn kani_has_pending_sigkill_exact() {
        let task_bits: u64 = kani::any();
        let group_bits: u64 = kani::any();
        assert_eq!(
            has_pending_sigkill(task_bits | group_bits),
            ((task_bits & SIGKILL_BIT) != 0) || ((group_bits & SIGKILL_BIT) != 0)
        );
    }
}
