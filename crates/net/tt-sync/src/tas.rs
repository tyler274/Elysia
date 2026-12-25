// SPDX-License-Identifier: MIT
//! IEEE 802.1Qbv Time-Aware Shaper (TSN Gate Control Lists with guard bands)
//! and ingress Bus Guardian policing with monotonic quarantine isolation.

/// Number of IEEE 802.1Q traffic classes (`0..8`).
pub const NUM_TRAFFIC_CLASSES: usize = 8;
/// Maximum number of Gate Control List (GCL) entries per cycle.
pub const MAX_GCL_ENTRIES: usize = 64;

/// Errors constructing or validating a [`TasSchedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TasError {
    /// GCL entry slice is empty.
    EmptySchedule,
    /// GCL entry count exceeds [`MAX_GCL_ENTRIES`].
    TooManyEntries,
    /// An entry has a zero-nanosecond time interval.
    ZeroInterval,
    /// Cycle duration arithmetic overflowed `u64`.
    Overflow,
    /// Guard band is greater than or equal to the cycle duration.
    InvalidGuardBand,
}

/// One IEEE 802.1Qbv Gate Control List (GCL) entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GclEntry {
    /// Bitmask of open traffic classes (bit `tc` = class `tc` allowed).
    pub gate_mask: u8,
    /// Window duration in nanoseconds (strictly `> 0`).
    pub interval_ns: u64,
}

/// Active gate state returned for a specific timestamp inside a cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateDecision {
    /// Active GCL entry index.
    pub entry_index: usize,
    /// Open traffic-class bitmask.
    pub gate_mask: u8,
    /// Phase offset inside `[0, cycle_time_ns)`.
    pub cycle_phase_ns: u64,
    /// Nanoseconds remaining until the active GCL entry closes.
    pub remaining_ns: u64,
}

/// Reason an egress frame was denied by [`TasSchedule::admit_egress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateReject {
    /// Current time is earlier than `base_time_ns`.
    BeforeBaseTime,
    /// Traffic class index is `>= NUM_TRAFFIC_CLASSES`.
    InvalidTrafficClass,
    /// Frame transmission duration is zero.
    InvalidDuration,
    /// Gate for the requested traffic class is closed.
    ClosedGate,
    /// Remaining window is shorter than `frame_tx_ns + guard_band_ns`.
    GuardBand,
}

/// Validated IEEE 802.1Qbv Gate Control List schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TasSchedule {
    base_time_ns: u64,
    cycle_time_ns: u64,
    guard_band_ns: u64,
    len: usize,
    entries: [GclEntry; MAX_GCL_ENTRIES],
}

impl TasSchedule {
    /// Constructs and validates a periodic TSN GCL schedule.
    pub fn new(
        base_time_ns: u64,
        guard_band_ns: u64,
        entries_in: &[GclEntry],
    ) -> Result<Self, TasError> {
        if entries_in.is_empty() {
            return Err(TasError::EmptySchedule);
        }
        if entries_in.len() > MAX_GCL_ENTRIES {
            return Err(TasError::TooManyEntries);
        }
        let mut entries = [GclEntry {
            gate_mask: 0,
            interval_ns: 0,
        }; MAX_GCL_ENTRIES];
        let mut cycle_time_ns = 0u64;
        for (i, &e) in entries_in.iter().enumerate() {
            if e.interval_ns == 0 {
                return Err(TasError::ZeroInterval);
            }
            cycle_time_ns = cycle_time_ns
                .checked_add(e.interval_ns)
                .ok_or(TasError::Overflow)?;
            entries[i] = e;
        }
        if guard_band_ns >= cycle_time_ns {
            return Err(TasError::InvalidGuardBand);
        }
        Ok(Self {
            base_time_ns,
            cycle_time_ns,
            guard_band_ns,
            len: entries_in.len(),
            entries,
        })
    }

    /// Returns the total periodic cycle duration in nanoseconds.
    #[must_use]
    pub const fn cycle_time_ns(&self) -> u64 {
        self.cycle_time_ns
    }

    /// Returns the configured base start time in nanoseconds.
    #[must_use]
    pub const fn base_time_ns(&self) -> u64 {
        self.base_time_ns
    }

    /// Returns the configured guard band in nanoseconds.
    #[must_use]
    pub const fn guard_band_ns(&self) -> u64 {
        self.guard_band_ns
    }

    /// Computes the active gate entry and remaining window time at `now_ns`.
    #[must_use]
    pub fn gate_state_at(&self, now_ns: u64) -> Option<GateDecision> {
        if now_ns < self.base_time_ns {
            return None;
        }
        let phase = (now_ns - self.base_time_ns) % self.cycle_time_ns;
        let mut cursor = 0u64;
        for (i, entry) in self.entries.iter().enumerate().take(self.len) {
            let end = cursor + entry.interval_ns;
            if phase < end {
                return Some(GateDecision {
                    entry_index: i,
                    gate_mask: entry.gate_mask,
                    cycle_phase_ns: phase,
                    remaining_ns: end - phase,
                });
            }
            cursor = end;
        }
        None
    }

    /// Admits an egress frame of `frame_tx_ns` on `tc` iff its gate is open and
    /// transmission completes before gate close (respecting the guard band).
    pub fn admit_egress(&self, tc: u8, now_ns: u64, frame_tx_ns: u64) -> Result<u64, GateReject> {
        if usize::from(tc) >= NUM_TRAFFIC_CLASSES {
            return Err(GateReject::InvalidTrafficClass);
        }
        if frame_tx_ns == 0 {
            return Err(GateReject::InvalidDuration);
        }
        let decision = self
            .gate_state_at(now_ns)
            .ok_or(GateReject::BeforeBaseTime)?;
        if (decision.gate_mask & (1u8 << tc)) == 0 {
            return Err(GateReject::ClosedGate);
        }
        let needed = frame_tx_ns
            .checked_add(self.guard_band_ns)
            .ok_or(GateReject::GuardBand)?;
        if needed > decision.remaining_ns {
            return Err(GateReject::GuardBand);
        }
        Ok(decision.remaining_ns - needed)
    }
}

/// Fault isolation state of an ingress [`BusGuardianPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum FaultState {
    /// Normal operation within time window and byte budget.
    Healthy = 0,
    /// One or more violations observed below isolation threshold.
    Warn = 1,
    /// Port quarantined fail-closed until quorum reset.
    Isolated = 2,
}

/// Reason an ingress frame was rejected by [`BusGuardianPolicy::admit_ingress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardianReject {
    /// Port is quarantined in [`FaultState::Isolated`].
    Isolated,
    /// Frame arrived outside the permitted TSN gate window.
    WindowClosed,
    /// Frame exceeds the remaining per-cycle byte budget.
    BudgetExceeded,
    /// Traffic class is out of range (`>= NUM_TRAFFIC_CLASSES`).
    InvalidTrafficClass,
}

/// Per-port ingress Bus Guardian policing synchronized to [`TasSchedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusGuardianPolicy {
    schedule: TasSchedule,
    cycle_byte_budget: u64,
    bytes_used_in_cycle: u64,
    current_cycle: u64,
    consecutive_violations: u32,
    max_violations: u32,
    state: FaultState,
}

impl BusGuardianPolicy {
    /// Creates a new ingress Bus Guardian policer synced to `schedule`.
    #[must_use]
    pub const fn new(schedule: TasSchedule, cycle_byte_budget: u64, max_violations: u32) -> Self {
        Self {
            schedule,
            cycle_byte_budget,
            bytes_used_in_cycle: 0,
            current_cycle: 0,
            consecutive_violations: 0,
            max_violations: if max_violations == 0 {
                1
            } else {
                max_violations
            },
            state: FaultState::Healthy,
        }
    }

    /// Returns the current fault state.
    #[must_use]
    pub const fn state(&self) -> FaultState {
        self.state
    }

    fn record_violation(&mut self) {
        self.consecutive_violations = self.consecutive_violations.saturating_add(1);
        if self.consecutive_violations >= self.max_violations {
            self.state = FaultState::Isolated;
        } else if self.state == FaultState::Healthy {
            self.state = FaultState::Warn;
        }
    }

    /// Polices one incoming frame against quarantine state, TSN gate mask, and cycle budget.
    pub fn admit_ingress(
        &mut self,
        tc: u8,
        now_ns: u64,
        frame_bytes: u64,
    ) -> Result<u64, GuardianReject> {
        if self.state == FaultState::Isolated {
            return Err(GuardianReject::Isolated);
        }
        if usize::from(tc) >= NUM_TRAFFIC_CLASSES {
            self.record_violation();
            return Err(GuardianReject::InvalidTrafficClass);
        }
        let Some(decision) = self.schedule.gate_state_at(now_ns) else {
            self.record_violation();
            return Err(GuardianReject::WindowClosed);
        };
        let cycle_idx = (now_ns - self.schedule.base_time_ns()) / self.schedule.cycle_time_ns();
        if cycle_idx != self.current_cycle {
            self.current_cycle = cycle_idx;
            self.bytes_used_in_cycle = 0;
        }
        if (decision.gate_mask & (1u8 << tc)) == 0 {
            self.record_violation();
            return Err(GuardianReject::WindowClosed);
        }
        let Some(next_used) = self.bytes_used_in_cycle.checked_add(frame_bytes) else {
            self.record_violation();
            return Err(GuardianReject::BudgetExceeded);
        };
        if next_used > self.cycle_byte_budget {
            self.record_violation();
            return Err(GuardianReject::BudgetExceeded);
        }
        self.bytes_used_in_cycle = next_used;
        self.consecutive_violations = 0;
        Ok(self.cycle_byte_budget - next_used)
    }

    /// Clears quarantine only when an explicit external quorum attestation flag is supplied.
    pub fn reset_with_quorum(&mut self, quorum_verified: bool) -> bool {
        if !quorum_verified {
            return false;
        }
        self.state = FaultState::Healthy;
        self.consecutive_violations = 0;
        self.bytes_used_in_cycle = 0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_schedule() -> TasSchedule {
        TasSchedule::new(
            1_000,
            50,
            &[
                GclEntry {
                    gate_mask: 0b0000_0001, // TC0 TT slot
                    interval_ns: 400,
                },
                GclEntry {
                    gate_mask: 0b1111_1110, // best-effort classes
                    interval_ns: 600,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn tas_enforces_windows_and_guard_band() {
        let sched = sample_schedule();
        assert_eq!(sched.cycle_time_ns(), 1_000);
        assert_eq!(
            sched.admit_egress(0, 999, 10),
            Err(GateReject::BeforeBaseTime)
        );
        assert_eq!(sched.admit_egress(0, 1_000, 100), Ok(250));
        // Remaining 100ns, frame 60ns + guard 50ns = 110ns -> rejected!
        assert_eq!(sched.admit_egress(0, 1_300, 60), Err(GateReject::GuardBand));
        // TC1 closed during TC0 slot.
        assert_eq!(
            sched.admit_egress(1, 1_100, 50),
            Err(GateReject::ClosedGate)
        );
        // Next cycle wraps cleanly.
        assert_eq!(sched.admit_egress(1, 2_500, 200), Ok(250));
    }

    #[test]
    fn bus_guardian_isolates_babbling_idiot_fail_closed() {
        let sched = sample_schedule();
        let mut guard = BusGuardianPolicy::new(sched, 1_500, 2);
        assert_eq!(guard.admit_ingress(0, 1_050, 1_000), Ok(500));
        // Violation 1: closed window -> Warn
        assert_eq!(
            guard.admit_ingress(1, 1_100, 100),
            Err(GuardianReject::WindowClosed)
        );
        assert_eq!(guard.state(), FaultState::Warn);
        // Violation 2: budget exceeded -> Isolated
        assert_eq!(
            guard.admit_ingress(0, 1_200, 600),
            Err(GuardianReject::BudgetExceeded)
        );
        assert_eq!(guard.state(), FaultState::Isolated);
        // Even valid window/size rejected while isolated.
        assert_eq!(
            guard.admit_ingress(0, 2_050, 10),
            Err(GuardianReject::Isolated)
        );
        assert!(!guard.reset_with_quorum(false));
        assert_eq!(guard.state(), FaultState::Isolated);
        assert!(guard.reset_with_quorum(true));
        assert_eq!(guard.state(), FaultState::Healthy);
    }
}
