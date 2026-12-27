//! Pure-safe Linux `rseq(2)` restartable sequence validation and `pidfd`
//! v7.4+ flag/signal contracts.

/// `rseq(2)` flag to unregister the current thread's `rseq` area.
pub const RSEQ_FLAG_UNREGISTER: u32 = 1;
/// Required byte alignment for `struct rseq`.
pub const RSEQ_ALIGN: u64 = 32;
/// Minimum accepted `struct rseq` ABI size.
pub const RSEQ_MIN_STRUCT_SIZE: u32 = 32;
/// Maximum accepted `struct rseq` ABI size.
pub const RSEQ_MAX_STRUCT_SIZE: u32 = 64;
/// Canonical x86_64/arm64 48-bit user VA exclusive upper bound.
pub const USER_VA_LIMIT_48: u64 = 0x0000_8000_0000_0000;

/// `pidfd_open` flag: non-blocking pidfd.
pub const PIDFD_NONBLOCK_FLAG: u32 = 0o4000;
/// `pidfd_open` flag: thread-scoped pidfd (`PIDFD_THREAD`).
pub const PIDFD_THREAD_FLAG: u32 = 0o2000000;
/// Valid `pidfd_open` flag bitmask.
pub const PIDFD_OPEN_VALID_FLAGS: u32 = PIDFD_NONBLOCK_FLAG | PIDFD_THREAD_FLAG;

/// `pidfd_send_signal` scope: signal the referenced thread.
pub const PIDFD_SIGNAL_THREAD: u32 = 1 << 0;
/// `pidfd_send_signal` scope: signal the thread group.
pub const PIDFD_SIGNAL_THREAD_GROUP: u32 = 1 << 1;
/// `pidfd_send_signal` scope: signal the process group.
pub const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 1 << 2;
/// Valid `pidfd_send_signal` scope mask.
pub const PIDFD_SIGNAL_SCOPE_MASK: u32 =
    PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_THREAD_GROUP | PIDFD_SIGNAL_PROCESS_GROUP;
/// Maximum POSIX/RT signal number accepted by `pidfd_send_signal`.
pub const MAX_PIDFD_SIGNAL: i32 = 64;

/// Errors returned by `rseq(2)` and `pidfd` v7.4+ validation helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfdRseqError {
    /// Unknown flag bits or conflicting scope flags (`EINVAL`).
    InvalidFlags,
    /// Invalid pointer alignment, kernel VA, or wrapping range (`EFAULT`/`EINVAL`).
    InvalidAddress,
    /// Invalid struct size or signal number (`EINVAL`).
    InvalidValue,
}

/// Validates `rseq(2)` syscall arguments.
pub const fn validate_rseq_args(
    rseq_ptr: u64,
    rseq_len: u32,
    flags: u32,
) -> Result<(), PidfdRseqError> {
    if (flags & !RSEQ_FLAG_UNREGISTER) != 0 {
        return Err(PidfdRseqError::InvalidFlags);
    }
    if rseq_len < RSEQ_MIN_STRUCT_SIZE || rseq_len > RSEQ_MAX_STRUCT_SIZE {
        return Err(PidfdRseqError::InvalidValue);
    }
    if rseq_ptr == 0 || (rseq_ptr & (RSEQ_ALIGN - 1)) != 0 {
        return Err(PidfdRseqError::InvalidAddress);
    }
    match rseq_ptr.checked_add(rseq_len as u64) {
        Some(end) if end <= USER_VA_LIMIT_48 => Ok(()),
        _ => Err(PidfdRseqError::InvalidAddress),
    }
}

/// Validates a restartable sequence critical section (`rseq_cs`) descriptor.
pub const fn validate_rseq_cs(
    start_ip: u64,
    post_commit_offset: u64,
    abort_ip: u64,
) -> Result<(), PidfdRseqError> {
    if start_ip == 0 || post_commit_offset == 0 || abort_ip == 0 {
        return Err(PidfdRseqError::InvalidAddress);
    }
    let end_ip = match start_ip.checked_add(post_commit_offset) {
        Some(end) if end <= USER_VA_LIMIT_48 => end,
        _ => return Err(PidfdRseqError::InvalidAddress),
    };
    if abort_ip >= USER_VA_LIMIT_48 {
        return Err(PidfdRseqError::InvalidAddress);
    }
    // Abort trampoline must reside outside the critical section itself.
    if abort_ip >= start_ip && abort_ip < end_ip {
        return Err(PidfdRseqError::InvalidAddress);
    }
    Ok(())
}

/// Validates `pidfd_open(2)` flags including Linux 7.4+ `PIDFD_THREAD`.
pub const fn validate_pidfd_open_flags(flags: u32) -> Result<(), PidfdRseqError> {
    if (flags & !PIDFD_OPEN_VALID_FLAGS) != 0 {
        return Err(PidfdRseqError::InvalidFlags);
    }
    Ok(())
}

/// Validates `pidfd_getfd(2)` flags (must be zero per Linux ABI).
pub const fn validate_pidfd_getfd_flags(flags: u32) -> Result<(), PidfdRseqError> {
    if flags != 0 {
        return Err(PidfdRseqError::InvalidFlags);
    }
    Ok(())
}

/// Validates `pidfd_send_signal(2)` signal number and scope flag exclusivity.
pub const fn validate_pidfd_send_signal(sig: i32, flags: u32) -> Result<(), PidfdRseqError> {
    if sig < 0 || sig > MAX_PIDFD_SIGNAL {
        return Err(PidfdRseqError::InvalidValue);
    }
    if (flags & !PIDFD_SIGNAL_SCOPE_MASK) != 0 {
        return Err(PidfdRseqError::InvalidFlags);
    }
    // At most one scope flag may be specified.
    if flags.count_ones() > 1 {
        return Err(PidfdRseqError::InvalidFlags);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rseq_and_pidfd_v74_validation() {
        assert_eq!(validate_rseq_args(0x4000, 32, 0), Ok(()));
        assert_eq!(
            validate_rseq_args(0x4004, 32, 0),
            Err(PidfdRseqError::InvalidAddress)
        );
        assert_eq!(
            validate_rseq_args(0xffff_8000_0000_0000, 32, 0),
            Err(PidfdRseqError::InvalidAddress)
        );
        assert_eq!(validate_rseq_cs(0x4000, 0x20, 0x4020), Ok(()));
        assert_eq!(
            validate_rseq_cs(0x4000, 0x20, 0x4010),
            Err(PidfdRseqError::InvalidAddress)
        );
        assert_eq!(
            validate_pidfd_open_flags(PIDFD_NONBLOCK_FLAG | PIDFD_THREAD_FLAG),
            Ok(())
        );
        assert_eq!(
            validate_pidfd_open_flags(1),
            Err(PidfdRseqError::InvalidFlags)
        );
        assert_eq!(validate_pidfd_getfd_flags(0), Ok(()));
        assert_eq!(
            validate_pidfd_getfd_flags(1),
            Err(PidfdRseqError::InvalidFlags)
        );
        assert_eq!(validate_pidfd_send_signal(15, PIDFD_SIGNAL_THREAD), Ok(()));
        assert_eq!(
            validate_pidfd_send_signal(15, PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_PROCESS_GROUP),
            Err(PidfdRseqError::InvalidFlags)
        );
        assert_eq!(
            validate_pidfd_send_signal(65, 0),
            Err(PidfdRseqError::InvalidValue)
        );
    }
}
