//! `SO_PASSPIDFD_THREAD` thread-scoped pidfd credential lifecycle coordinator.

#[cfg(all(loom, test))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(loom, test)))]
use core::sync::atomic::{AtomicU8, Ordering};

/// Lifecycle state of a thread-scoped pidfd credential handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PidfdState {
    /// Opened and bound to a live thread/tgid pair.
    Open = 0,
    /// Delivered over Unix socket ancillary data (`SCM_RIGHTS` / `SO_PASSPIDFD_THREAD`).
    Delivered = 1,
    /// Closed exactly once; no further delivery or inspection allowed.
    Closed = 2,
}

/// Thread-scoped credential token carried by `SO_PASSPIDFD_THREAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidfdCred {
    /// Owning thread group ID (`tgid`).
    pub tgid: u32,
    /// Specific thread ID (`tid`).
    pub tid: u32,
    /// Effective UID at creation.
    pub uid: u32,
    /// Monotonic credential generation (prevents PID reuse confusion).
    pub generation: u64,
}

/// Errors emitted by thread-scoped pidfd operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfdError {
    /// Peer `tgid` did not match the thread-scoped credential owner.
    CrossTgidDenied,
    /// Credential generation was stale (possible PID reuse).
    StaleGeneration,
    /// Handle was not in the required lifecycle state.
    InvalidState,
}

/// Lock-free single-close `SO_PASSPIDFD_THREAD` credential handle.
pub struct ThreadPidfd {
    cred: PidfdCred,
    state: AtomicU8,
}

impl ThreadPidfd {
    /// Creates an open thread-scoped pidfd handle (`const fn` outside `loom`).
    #[cfg(not(all(loom, test)))]
    #[must_use]
    pub const fn new(cred: PidfdCred) -> Self {
        Self {
            cred,
            state: AtomicU8::new(PidfdState::Open as u8),
        }
    }

    /// Creates an open thread-scoped pidfd handle under `loom`.
    #[cfg(all(loom, test))]
    #[must_use]
    pub fn new(cred: PidfdCred) -> Self {
        Self {
            cred,
            state: AtomicU8::new(PidfdState::Open as u8),
        }
    }

    /// Validates peer `tgid`/generation and transitions `OPEN -> DELIVERED` once.
    pub fn deliver(
        &self,
        expected_tgid: u32,
        min_generation: u64,
    ) -> Result<PidfdCred, PidfdError> {
        if self.cred.tgid != expected_tgid {
            return Err(PidfdError::CrossTgidDenied);
        }
        if self.cred.generation < min_generation {
            return Err(PidfdError::StaleGeneration);
        }
        if self
            .state
            .compare_exchange(
                PidfdState::Open as u8,
                PidfdState::Delivered as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            Ok(self.cred)
        } else {
            Err(PidfdError::InvalidState)
        }
    }

    /// Closes the handle exactly once (`OPEN | DELIVERED -> CLOSED`).
    pub fn try_close(&self) -> bool {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            if cur == PidfdState::Closed as u8 {
                return false;
            }
            if self
                .state
                .compare_exchange(
                    cur,
                    PidfdState::Closed as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Returns current lifecycle state.
    #[must_use]
    pub fn state(&self) -> PidfdState {
        match self.state.load(Ordering::Acquire) {
            0 => PidfdState::Open,
            1 => PidfdState::Delivered,
            _ => PidfdState::Closed,
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn thread_pidfd_enforces_tgid_generation_and_single_close() {
        let cred = PidfdCred {
            tgid: 100,
            tid: 105,
            uid: 1000,
            generation: 42,
        };
        let p = ThreadPidfd::new(cred);
        assert_eq!(p.deliver(101, 42), Err(PidfdError::CrossTgidDenied));
        assert_eq!(p.deliver(100, 43), Err(PidfdError::StaleGeneration));
        assert_eq!(p.deliver(100, 42), Ok(cred));
        assert_eq!(p.deliver(100, 42), Err(PidfdError::InvalidState));
        assert!(p.try_close());
        assert!(!p.try_close());
        assert_eq!(p.state(), PidfdState::Closed);
    }
}
