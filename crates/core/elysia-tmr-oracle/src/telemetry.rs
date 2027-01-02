//! Live pure-safe CPU consensus telemetry engine (`DAB-3760`, Wave 56A).
//!
//! Combines [`TmrVmOracle`] `2oo3` fault masking, `OM(1)` Byzantine
//! equivocation defeat, [`ftmr::clock_sync::detect_clique`] Welch-Lynch
//! Fault-Tolerant Midpoint updates, and alternating quarantine recovery
//! tracking into a fixed-size `#![no_std]` state machine suitable for
//! `/proc/kdebug` reporting.

use core::fmt;

use ftmr::clock_sync::{CliqueVerdict, detect_clique};
use ftmr::consensus::OM1_NODES;

use crate::oracle::{OracleFrameVerdict, TmrVmOracle, VmFaultInjection, VmFaultKind};

/// Default precision tolerance (ns) used by [`ConsensusTelemetry::step_default_cycle`].
pub const DEFAULT_CLOCK_PRECISION_NS: u64 = 10;

/// Compact copyable classification of the latest clock-clique check.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockVerdictCode {
    /// At least `n - f` clocks, including the local clock, agree within precision.
    Synchronized = 0,
    /// At least `n - f` clocks agree, but the local clock lies outside the clique.
    LocalOutOfSync = 1,
    /// Fewer than `n - f` clocks agree within precision.
    NoQuorum = 2,
    /// Clock configuration was rejected by `detect_clique`.
    Invalid = 3,
}

impl ClockVerdictCode {
    /// Returns the stable lowercase key-value token emitted in `/proc/kdebug`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synchronized => "synchronized",
            Self::LocalOutOfSync => "local_out_of_sync",
            Self::NoQuorum => "no_quorum",
            Self::Invalid => "invalid",
        }
    }
}

/// Inputs for one live CPU consensus telemetry cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusCycleInput {
    /// Logical frame index for fault-injection scheduling.
    pub frame: u32,
    /// Nominal replica value for the 3-VM `2oo3` TMR vote.
    pub base_value: i64,
    /// Optional fault injected into one TMR replica on this cycle.
    pub tmr_fault: Option<VmFaultInjection>,
    /// True commander values for the 4-VM `OM(1)` equivocation check.
    pub om1_values: [i64; OM1_NODES],
    /// Index (`0..4`) of the equivocating replica in the `OM(1)` check.
    pub om1_faulty_vm: usize,
    /// Conflicting value injected by `om1_faulty_vm`.
    pub om1_lie_value: i64,
    /// Default value used by `OM(1)` when no majority exists.
    pub om1_default: i64,
    /// Four cluster clock readings (ns) for FTM midpoint and clique detection.
    pub clock_readings: [i64; OM1_NODES],
    /// Index (`0..4`) of the local clock for clique classification.
    pub local_clock: usize,
    /// Maximum allowed clock skew (ns) from the FTM midpoint.
    pub clock_precision_ns: u64,
}

/// Immutable telemetry snapshot returned after a consensus cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusSnapshot {
    /// Total live consensus cycles executed.
    pub rounds: u64,
    /// Total `2oo3` TMR frames where a single replica fault was masked and isolated.
    pub masked_faults: u64,
    /// Total `OM(1)` exchanges where loyal replicas defeated equivocation.
    pub om1_defeated: u64,
    /// Total cycles where TMR or `OM(1)` latched fail-safe.
    pub fail_safe_latches: u64,
    /// Latest Welch-Lynch Fault-Tolerant Midpoint (ns).
    pub clock_skew_midpoint: i64,
    /// Precision tolerance (ns) applied during the latest clock-clique check.
    pub clock_precision_ns: u64,
    /// Number of clocks inside the synchronized clique on the latest cycle.
    pub clock_sync_count: u8,
    /// Verdict of the latest clock-clique check.
    pub clock_verdict: ClockVerdictCode,
    /// `true` while a previously isolated fault awaits a clean recovery cycle.
    pub quarantine_active: bool,
    /// Total clean recoveries that cleared an active quarantine.
    pub quarantine_recoveries: u64,
    /// `true` when the latest TMR, `OM(1)`, and clock checks all succeeded.
    pub healthy: bool,
}

impl ConsensusSnapshot {
    /// Appends consensus telemetry key-value fields and a trailing newline for `/proc/kdebug`.
    pub fn write_kdebug_fields(&self, w: &mut impl fmt::Write) -> fmt::Result {
        writeln!(
            w,
            " consensus_rounds={} masked_faults={} om1_defeated={} fail_safe_latches={} clock_skew_mid={} clock_sync_count={} clock_verdict={} quarantine_active={} quarantine_recoveries={} consensus_ok={}",
            self.rounds,
            self.masked_faults,
            self.om1_defeated,
            self.fail_safe_latches,
            self.clock_skew_midpoint,
            self.clock_sync_count,
            self.clock_verdict.as_str(),
            u8::from(self.quarantine_active),
            self.quarantine_recoveries,
            u8::from(self.healthy),
        )
    }
}

/// Pure-safe, fixed-size telemetry engine driving live CPU consensus checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusTelemetry {
    rounds: u64,
    masked_faults: u64,
    om1_defeated: u64,
    fail_safe_latches: u64,
    clock_skew_midpoint: i64,
    clock_precision_ns: u64,
    clock_sync_count: u8,
    clock_verdict: ClockVerdictCode,
    quarantine_active: bool,
    quarantine_recoveries: u64,
    healthy: bool,
}

impl ConsensusTelemetry {
    /// Creates a zeroed telemetry engine ready for static initialization.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rounds: 0,
            masked_faults: 0,
            om1_defeated: 0,
            fail_safe_latches: 0,
            clock_skew_midpoint: 0,
            clock_precision_ns: DEFAULT_CLOCK_PRECISION_NS,
            clock_sync_count: 0,
            clock_verdict: ClockVerdictCode::Invalid,
            quarantine_active: false,
            quarantine_recoveries: 0,
            healthy: false,
        }
    }

    /// Returns a copy of the current telemetry counters and latest clock state.
    #[must_use]
    pub const fn snapshot(&self) -> ConsensusSnapshot {
        ConsensusSnapshot {
            rounds: self.rounds,
            masked_faults: self.masked_faults,
            om1_defeated: self.om1_defeated,
            fail_safe_latches: self.fail_safe_latches,
            clock_skew_midpoint: self.clock_skew_midpoint,
            clock_precision_ns: self.clock_precision_ns,
            clock_sync_count: self.clock_sync_count,
            clock_verdict: self.clock_verdict,
            quarantine_active: self.quarantine_active,
            quarantine_recoveries: self.quarantine_recoveries,
            healthy: self.healthy,
        }
    }

    /// Executes one live consensus cycle over `2oo3` TMR, `OM(1)`, clock sync,
    /// and quarantine recovery state.
    pub fn step_live_cycle(&mut self, input: ConsensusCycleInput) -> ConsensusSnapshot {
        self.rounds = self.rounds.saturating_add(1);

        let mut oracle = TmrVmOracle::new_strict();
        let tmr_verdict =
            oracle.step_tmr_frame(input.frame, input.base_value, [input.tmr_fault, None]);
        let tmr_ok = match tmr_verdict {
            OracleFrameVerdict::Masked {
                value,
                faulty_vm: Some(_),
            } => {
                self.masked_faults = self.masked_faults.saturating_add(1);
                self.quarantine_active = true;
                value == input.base_value
            }
            OracleFrameVerdict::Masked {
                value,
                faulty_vm: None,
            } => {
                if self.quarantine_active {
                    self.quarantine_active = false;
                    self.quarantine_recoveries = self.quarantine_recoveries.saturating_add(1);
                }
                value == input.base_value
            }
            OracleFrameVerdict::FailSafeLatched
            | OracleFrameVerdict::EquivocationDefeated { .. } => {
                self.fail_safe_latches = self.fail_safe_latches.saturating_add(1);
                false
            }
        };

        let om1_verdict = TmrVmOracle::evaluate_om1_equivocation(
            input.om1_values,
            input.om1_faulty_vm,
            input.om1_lie_value,
            input.om1_default,
        );
        let om1_ok = match om1_verdict {
            OracleFrameVerdict::EquivocationDefeated { .. } => {
                self.om1_defeated = self.om1_defeated.saturating_add(1);
                true
            }
            OracleFrameVerdict::FailSafeLatched | OracleFrameVerdict::Masked { .. } => {
                self.fail_safe_latches = self.fail_safe_latches.saturating_add(1);
                false
            }
        };

        self.clock_precision_ns = input.clock_precision_ns;
        let clock_ok = match detect_clique(
            &input.clock_readings,
            input.local_clock,
            1,
            input.clock_precision_ns,
        ) {
            Ok(report) => {
                self.clock_skew_midpoint = report.midpoint;
                self.clock_sync_count =
                    u8::try_from(report.synchronized_count()).unwrap_or(u8::MAX);
                self.clock_verdict = match report.verdict {
                    CliqueVerdict::Synchronized => ClockVerdictCode::Synchronized,
                    CliqueVerdict::LocalOutOfSync => ClockVerdictCode::LocalOutOfSync,
                    CliqueVerdict::NoQuorum => ClockVerdictCode::NoQuorum,
                };
                report.verdict == CliqueVerdict::Synchronized
            }
            Err(_) => {
                self.clock_sync_count = 0;
                self.clock_verdict = ClockVerdictCode::Invalid;
                false
            }
        };

        self.healthy = tmr_ok && om1_ok && clock_ok;
        self.snapshot()
    }

    /// Executes one deterministic live cycle exercising alternating TMR fault
    /// masking and quarantine recovery alongside `OM(1)` and FTM clock sync.
    pub fn step_default_cycle(&mut self) -> ConsensusSnapshot {
        let frame = u32::try_from(self.rounds).unwrap_or(u32::MAX);
        let inject_fault = (self.rounds & 1) == 0;
        let base_value = 1000_i64.wrapping_add(i64::from(frame & 0xFF));
        let tmr_fault = if inject_fault {
            Some(VmFaultInjection {
                vm_index: 1,
                kind: VmFaultKind::BitFlip { mask: 0x0f0f },
                active_from_frame: frame,
                active_until_frame: frame,
            })
        } else {
            None
        };
        let skew_base = 100_i64.saturating_add(i64::from(frame & 0x3F).saturating_mul(100));
        let outlier = if inject_fault {
            skew_base.saturating_add(5000)
        } else {
            skew_base.saturating_sub(4000)
        };
        self.step_live_cycle(ConsensusCycleInput {
            frame,
            base_value,
            tmr_fault,
            om1_values: [10, 20, 30, 999],
            om1_faulty_vm: 3,
            om1_lie_value: 777,
            om1_default: -1,
            clock_readings: [
                skew_base,
                skew_base.saturating_add(2),
                skew_base.saturating_sub(2),
                outlier,
            ],
            local_clock: 0,
            clock_precision_ns: DEFAULT_CLOCK_PRECISION_NS,
        })
    }
}

impl Default for ConsensusTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn default_cycles_mask_quarantine_and_recover() {
        let mut engine = ConsensusTelemetry::new();
        let s1 = engine.step_default_cycle();
        assert_eq!(s1.rounds, 1);
        assert_eq!(s1.masked_faults, 1);
        assert_eq!(s1.om1_defeated, 1);
        assert_eq!(s1.fail_safe_latches, 0);
        assert_eq!(s1.clock_skew_midpoint, 101);
        assert_eq!(s1.clock_sync_count, 3);
        assert_eq!(s1.clock_verdict, ClockVerdictCode::Synchronized);
        assert!(s1.quarantine_active);
        assert_eq!(s1.quarantine_recoveries, 0);
        assert!(s1.healthy);

        let s2 = engine.step_default_cycle();
        assert_eq!(s2.rounds, 2);
        assert_eq!(s2.masked_faults, 1);
        assert_eq!(s2.om1_defeated, 2);
        assert_eq!(s2.fail_safe_latches, 0);
        assert_eq!(s2.clock_skew_midpoint, 199);
        assert_eq!(s2.clock_sync_count, 3);
        assert_eq!(s2.clock_verdict, ClockVerdictCode::Synchronized);
        assert!(!s2.quarantine_active);
        assert_eq!(s2.quarantine_recoveries, 1);
        assert!(s2.healthy);
    }

    #[test]
    fn split_clock_clique_marks_unhealthy() {
        let mut engine = ConsensusTelemetry::new();
        let snap = engine.step_live_cycle(ConsensusCycleInput {
            frame: 0,
            base_value: 7,
            tmr_fault: None,
            om1_values: [1, 2, 3, 4],
            om1_faulty_vm: 2,
            om1_lie_value: 99,
            om1_default: 0,
            clock_readings: [0, 0, 1000, 1000],
            local_clock: 0,
            clock_precision_ns: 5,
        });
        assert_eq!(snap.clock_verdict, ClockVerdictCode::NoQuorum);
        assert!(!snap.healthy);
        assert_eq!(snap.fail_safe_latches, 0);
        assert_eq!(snap.om1_defeated, 1);
    }
}
