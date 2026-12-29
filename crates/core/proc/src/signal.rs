//! Pure-safe Linux `rt_sigaction(2)` signal-number and action-mutation validation.

/// Maximum Linux standard + real-time signal number (`1..=64`).
pub const MAX_LINUX_SIGNALS: u32 = 64;
/// Uncatchable termination signal (`SIGKILL`).
pub const SIGKILL_NUM: u32 = 9;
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
}
