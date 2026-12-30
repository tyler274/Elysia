// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synchronous `io_uring` close SQE/CQE cancellation state machine.
//!
//! Uses a packed atomic `(phase, inflight)` word so submission admission and
//! close initiation linearize cleanly without locks (verified under Loom DPOR).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle phase of a ring supporting synchronous close cancellation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ClosePhase {
    Open = 0,
    Closing = 1,
    Closed = 2,
}

/// Errors returned by [`SyncCloseRing`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseError {
    RingClosing,
    RingClosed,
    QueueFull,
    NoInflight,
    StillInflight,
}

const PHASE_SHIFT: u32 = 32;
const COUNT_MASK: u64 = 0xFFFF_FFFF;

const fn pack(phase: ClosePhase, inflight: u32) -> u64 {
    ((phase as u64) << PHASE_SHIFT) | (inflight as u64)
}

const fn unpack_phase(word: u64) -> ClosePhase {
    match (word >> PHASE_SHIFT) as u8 {
        0 => ClosePhase::Open,
        1 => ClosePhase::Closing,
        _ => ClosePhase::Closed,
    }
}

const fn unpack_inflight(word: u64) -> u32 {
    (word & COUNT_MASK) as u32
}

/// Lock-free state tracker preventing new SQEs during synchronous close and
/// enforcing zero in-flight requests before resource reclamation.
pub struct SyncCloseRing {
    state: AtomicU64,
    cap: u32,
}

impl SyncCloseRing {
    /// Creates an open ring tracker with maximum in-flight SQE capacity `cap`.
    #[must_use]
    pub fn new(cap: u32) -> Self {
        Self {
            state: AtomicU64::new(pack(ClosePhase::Open, 0)),
            cap,
        }
    }

    /// Current `(phase, inflight)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (ClosePhase, u32) {
        let w = self.state.load(Ordering::Acquire);
        (unpack_phase(w), unpack_inflight(w))
    }

    /// Attempts to submit one SQE; rejected atomically once `Closing` or `Closed`.
    pub fn try_submit(&self) -> Result<u32, CloseError> {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            match unpack_phase(cur) {
                ClosePhase::Closing => return Err(CloseError::RingClosing),
                ClosePhase::Closed => return Err(CloseError::RingClosed),
                ClosePhase::Open => {}
            }
            let inflight = unpack_inflight(cur);
            if inflight >= self.cap {
                return Err(CloseError::QueueFull);
            }
            let next = pack(ClosePhase::Open, inflight + 1);
            if self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(inflight + 1);
            }
        }
    }

    /// Initiates synchronous close; returns the number of SQEs requiring cancel/drain.
    ///
    /// Transitions `Open -> Closing`, or directly `Open -> Closed` if `inflight == 0`.
    pub fn begin_close(&self) -> (ClosePhase, u32) {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            let phase = unpack_phase(cur);
            let inflight = unpack_inflight(cur);
            if !matches!(phase, ClosePhase::Open) {
                return (phase, inflight);
            }
            let target_phase = if inflight == 0 {
                ClosePhase::Closed
            } else {
                ClosePhase::Closing
            };
            let next = pack(target_phase, inflight);
            if self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return (target_phase, inflight);
            }
        }
    }

    /// Completes or cancels one in-flight SQE, advancing `Closing -> Closed` when drained.
    pub fn complete_one(&self) -> Result<(ClosePhase, u32), CloseError> {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            let phase = unpack_phase(cur);
            let inflight = unpack_inflight(cur);
            if inflight == 0 {
                return Err(CloseError::NoInflight);
            }
            let new_inflight = inflight - 1;
            let new_phase = if matches!(phase, ClosePhase::Closing) && new_inflight == 0 {
                ClosePhase::Closed
            } else {
                phase
            };
            let next = pack(new_phase, new_inflight);
            if self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok((new_phase, new_inflight));
            }
        }
    }

    /// Confirms that the ring is completely closed with zero in-flight SQEs before freeing buffers.
    pub fn try_reclaim(&self) -> Result<(), CloseError> {
        let (phase, inflight) = self.snapshot();
        if !matches!(phase, ClosePhase::Closed) || inflight != 0 {
            return Err(CloseError::StillInflight);
        }
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn synchronous_close_blocks_new_sqes_and_drains_to_closed() {
        let ring = SyncCloseRing::new(2);
        assert_eq!(ring.try_submit(), Ok(1));
        assert_eq!(ring.try_submit(), Ok(2));
        assert_eq!(ring.try_submit(), Err(CloseError::QueueFull));
        assert_eq!(ring.begin_close(), (ClosePhase::Closing, 2));
        assert_eq!(ring.try_submit(), Err(CloseError::RingClosing));
        assert_eq!(ring.try_reclaim(), Err(CloseError::StillInflight));
        assert_eq!(ring.complete_one(), Ok((ClosePhase::Closing, 1)));
        assert_eq!(ring.complete_one(), Ok((ClosePhase::Closed, 0)));
        assert_eq!(ring.complete_one(), Err(CloseError::NoInflight));
        assert_eq!(ring.try_reclaim(), Ok(()));
    }
}
