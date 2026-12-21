//! `RT-M6.4` opt-in fault recovery state machine with bounded recovery rate
//! and monotone partition quarantine escalation.

use crate::RtError;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Configured action when a partition faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultAction {
    /// Immediately terminate and quarantine the faulting partition.
    KillPartition,
    /// Restart the partition if within the bounded recovery rate.
    RestartPartition,
    /// Deliver the fault to a registered user-space supervisor handler.
    TrapToUserHandler,
}

/// Outcome returned by [`PartitionFaultState::record_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultOutcome {
    /// Partition terminated immediately (`KillPartition`).
    Killed,
    /// Partition restarted (`attempt` within current rate-limit window).
    Restarted {
        /// 1-based recovery attempt counter inside the active window.
        attempt: u32,
    },
    /// Fault delivered to user-space handler (`attempt` within current rate-limit window).
    TrappedToUser {
        /// 1-based recovery attempt counter inside the active window.
        attempt: u32,
    },
    /// Partition permanently quarantined due to fault loop or prior kill.
    Quarantined,
}

/// Configuration for [`PartitionFaultState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultPolicyConfig {
    /// Primary recovery action on fault.
    pub action: FaultAction,
    /// Maximum recoveries allowed within `window_ns` before quarantine escalation.
    pub max_recoveries_in_window: u32,
    /// Rate-limit sliding/tumbling window duration in nanoseconds (`> 0`).
    pub window_ns: u64,
}

impl FaultPolicyConfig {
    /// Validates the fault policy configuration.
    #[inline]
    pub const fn validate(self) -> Result<Self, RtError> {
        if self.window_ns == 0 {
            Err(RtError::InvalidFaultPolicy)
        } else {
            Ok(self)
        }
    }
}

/// Per-partition fault recovery & quarantine state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionFaultState {
    config: FaultPolicyConfig,
    window_start_ns: u64,
    recoveries_in_window: u32,
    total_faults: u64,
    quarantined: bool,
}

impl PartitionFaultState {
    /// Creates a new [`PartitionFaultState`] starting at `now_ns`.
    #[inline]
    pub const fn new(config: FaultPolicyConfig, now_ns: u64) -> Result<Self, RtError> {
        if let Err(e) = config.validate() {
            return Err(e);
        }
        Ok(Self {
            config,
            window_start_ns: now_ns,
            recoveries_in_window: 0,
            total_faults: 0,
            quarantined: false,
        })
    }

    /// Returns `true` if the partition has been permanently quarantined.
    #[inline]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    /// Returns total faults observed by this partition.
    #[inline]
    pub const fn total_faults(&self) -> u64 {
        self.total_faults
    }

    /// Records a fault at `now_ns` and returns the deterministic recovery outcome.
    /// Once `quarantined` is `true`, all subsequent faults return [`FaultOutcome::Quarantined`].
    pub fn record_fault(&mut self, now_ns: u64) -> FaultOutcome {
        self.total_faults = self.total_faults.saturating_add(1);
        if self.quarantined {
            return FaultOutcome::Quarantined;
        }

        match self.config.action {
            FaultAction::KillPartition => {
                self.quarantined = true;
                FaultOutcome::Killed
            }
            FaultAction::RestartPartition | FaultAction::TrapToUserHandler => {
                if now_ns.saturating_sub(self.window_start_ns) >= self.config.window_ns {
                    self.window_start_ns = now_ns;
                    self.recoveries_in_window = 0;
                }
                if self.recoveries_in_window >= self.config.max_recoveries_in_window {
                    self.quarantined = true;
                    return FaultOutcome::Quarantined;
                }
                self.recoveries_in_window += 1;
                let attempt = self.recoveries_in_window;
                if self.config.action == FaultAction::RestartPartition {
                    FaultOutcome::Restarted { attempt }
                } else {
                    FaultOutcome::TrappedToUser { attempt }
                }
            }
        }
    }
}

/// Lock-free atomic partition runtime budget & quarantine bit coordinator
/// (bit 63 = quarantined latch, bits `0..63` = remaining budget in ns).
pub struct AtomicPartitionBudget {
    packed: AtomicU64,
}

const QUARANTINE_BIT: u64 = 1u64 << 63;
const BUDGET_MASK: u64 = !QUARANTINE_BIT;

impl AtomicPartitionBudget {
    /// Creates a new atomic partition budget clamped to `BUDGET_MASK`.
    pub fn new(initial_budget_ns: u64) -> Self {
        let clamped = if initial_budget_ns > BUDGET_MASK {
            BUDGET_MASK
        } else {
            initial_budget_ns
        };
        Self {
            packed: AtomicU64::new(clamped),
        }
    }

    /// Atomically consumes up to `amount_ns` from the budget. Returns `Err(Quarantined)`
    /// if the quarantine latch is set, or `Ok(remaining_ns)` after deduction.
    pub fn try_consume(&self, amount_ns: u64) -> Result<u64, RtError> {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & QUARANTINE_BIT) != 0 {
                return Err(RtError::Quarantined);
            }
            let budget = cur & BUDGET_MASK;
            let next_budget = budget.saturating_sub(amount_ns);
            match self.packed.compare_exchange_weak(
                cur,
                next_budget,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_budget),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically replenishes budget to `new_budget_ns` (clamped to `BUDGET_MASK`) unless quarantined.
    pub fn replenish(&self, new_budget_ns: u64) -> Result<(), RtError> {
        let clamped = if new_budget_ns > BUDGET_MASK {
            BUDGET_MASK
        } else {
            new_budget_ns
        };
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & QUARANTINE_BIT) != 0 {
                return Err(RtError::Quarantined);
            }
            match self.packed.compare_exchange_weak(
                cur,
                clamped,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Permanently sets the monotone quarantine latch (clearing remaining budget).
    pub fn quarantine(&self) {
        self.packed.swap(QUARANTINE_BIT, Ordering::AcqRel);
    }

    /// Returns `(budget_ns, is_quarantined)` snapshot.
    pub fn snapshot(&self) -> (u64, bool) {
        let cur = self.packed.load(Ordering::Acquire);
        (cur & BUDGET_MASK, (cur & QUARANTINE_BIT) != 0)
    }
}
