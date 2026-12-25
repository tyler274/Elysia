// SPDX-License-Identifier: MIT
//! Lock-free atomic global-clock snapshot publisher (seqlock) and monotonic
//! Bus Guardian quarantine latch, dual-targeted for `core::sync::atomic` and
//! `loom::sync::atomic`.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering, fence};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering, fence};

use crate::tas::FaultState;

/// Consistent snapshot read from [`SharedClockSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockSnapshot {
    /// Synchronized global time in nanoseconds.
    pub global_time_ns: u64,
    /// Monotonic sync epoch counter.
    pub epoch: u64,
    /// Worst-case precision bound in nanoseconds.
    pub max_error_ns: u64,
}

/// Lock-free single-writer / multi-reader seqlock publishing synchronized time.
#[derive(Debug)]
pub struct SharedClockSnapshot {
    seq: AtomicU64,
    global_time_ns: AtomicU64,
    epoch: AtomicU64,
    max_error_ns: AtomicU64,
}

impl Default for SharedClockSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedClockSnapshot {
    /// Creates an uninitialized snapshot at epoch `0`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            global_time_ns: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            max_error_ns: AtomicU64::new(0),
        }
    }

    /// Creates an uninitialized snapshot at epoch `0`.
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            global_time_ns: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            max_error_ns: AtomicU64::new(0),
        }
    }

    /// Publishes a new consistent clock snapshot (single writer).
    ///
    /// Uses `AcqRel` on the odd-sequence RMW followed by `Release` payload
    /// stores and a `Release` even-sequence store so weakly ordered targets
    /// (AArch64) cannot hoist payload stores before the odd marker or sink
    /// them past the even commit marker.
    pub fn publish(&self, snap: ClockSnapshot) {
        let cur = self.seq.fetch_add(1, Ordering::AcqRel);
        self.global_time_ns
            .store(snap.global_time_ns, Ordering::Release);
        self.epoch.store(snap.epoch, Ordering::Release);
        self.max_error_ns
            .store(snap.max_error_ns, Ordering::Release);
        self.seq.store(cur.wrapping_add(2), Ordering::Release);
    }

    /// Attempts up to `max_retries` times to read a tear-free [`ClockSnapshot`].
    #[must_use]
    pub fn read_snapshot(&self, max_retries: usize) -> Option<ClockSnapshot> {
        let mut attempt = 0usize;
        while attempt <= max_retries {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) == 0 {
                let global_time_ns = self.global_time_ns.load(Ordering::Relaxed);
                let epoch = self.epoch.load(Ordering::Relaxed);
                let max_error_ns = self.max_error_ns.load(Ordering::Relaxed);
                fence(Ordering::Acquire);
                let s2 = self.seq.load(Ordering::Acquire);
                if s1 == s2 {
                    return Some(ClockSnapshot {
                        global_time_ns,
                        epoch,
                        max_error_ns,
                    });
                }
            }
            attempt += 1;
        }
        None
    }
}

/// Monotonic atomic latch encoding [`FaultState`] (`Healthy < Warn < Isolated`).
///
/// Once escalated to [`FaultState::Isolated`], concurrent policers can never
/// downgrade it back to `Healthy` or `Warn`.
#[derive(Debug)]
pub struct AtomicGuardianLatch {
    state: AtomicU64,
}

impl Default for AtomicGuardianLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicGuardianLatch {
    /// Creates a latch initialized to [`FaultState::Healthy`].
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(FaultState::Healthy as u64),
        }
    }

    /// Creates a latch initialized to [`FaultState::Healthy`].
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(FaultState::Healthy as u64),
        }
    }

    /// Reads the current [`FaultState`].
    #[must_use]
    pub fn load(&self) -> FaultState {
        match self.state.load(Ordering::Acquire) {
            0 => FaultState::Healthy,
            1 => FaultState::Warn,
            _ => FaultState::Isolated,
        }
    }

    /// Atomically escalates the latch to `max(current, target)` and returns the resulting state.
    pub fn escalate(&self, target: FaultState) -> FaultState {
        let want = target as u64;
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if cur >= want {
                return match cur {
                    0 => FaultState::Healthy,
                    1 => FaultState::Warn,
                    _ => FaultState::Isolated,
                };
            }
            match self
                .state
                .compare_exchange(cur, want, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return target,
                Err(observed) => cur = observed,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn snapshot_publish_and_read_roundtrip() {
        let bus = SharedClockSnapshot::new();
        let snap = ClockSnapshot {
            global_time_ns: 42_000_000,
            epoch: 3,
            max_error_ns: 25,
        };
        bus.publish(snap);
        assert_eq!(bus.read_snapshot(4), Some(snap));
    }

    #[test]
    fn latch_is_strictly_monotonic() {
        let latch = AtomicGuardianLatch::new();
        assert_eq!(latch.load(), FaultState::Healthy);
        assert_eq!(latch.escalate(FaultState::Warn), FaultState::Warn);
        assert_eq!(latch.escalate(FaultState::Healthy), FaultState::Warn);
        assert_eq!(latch.escalate(FaultState::Isolated), FaultState::Isolated);
        assert_eq!(latch.escalate(FaultState::Warn), FaultState::Isolated);
        assert_eq!(latch.escalate(FaultState::Healthy), FaultState::Isolated);
    }
}
