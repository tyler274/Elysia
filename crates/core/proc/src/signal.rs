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
}
