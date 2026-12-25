//! Multi-VM `2oo3`/TMR and Byzantine `OM(1)` fault-injection oracle.
//!
//! Reuses [`ftmr::exact::vote`], [`ftmr::quorum::QuorumState`], and
//! [`ftmr::consensus::om1_vector`] to evaluate fault masking and fail-closed
//! escalation across three TMR virtual machines or four `OM(1)` replicas.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

use ftmr::channel::{ChannelId, TMR_CHANNELS};
use ftmr::consensus::{OM1_NODES, om1_vector};
use ftmr::exact::{ExactVote, vote};
use ftmr::quorum::{DegradationPolicy, QuorumState};

/// Maximum number of virtual machines in an `OM(1)` fault-injection round.
pub const MAX_ORACLE_VMS: usize = OM1_NODES;

/// Synthetic fault injected into one virtual machine replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmFaultKind {
    /// No fault active.
    None,
    /// XORs the replica output with `mask`.
    BitFlip {
        /// Bitmask XORed into the replica value.
        mask: i64,
    },
    /// Drops the replica's output (`None`).
    Silent,
    /// Crashes the replica (persistent `None` during the fault window).
    Crash,
    /// Emits a corrupted out-of-range value (`value ^ i64::MIN`).
    Babble,
    /// Replays a stale previous-frame value.
    StaleReplay {
        /// Stale value replayed instead of the fresh frame output.
        stale_value: i64,
    },
    /// Sends divergent values across peer relays in an `OM(1)` round.
    ByzantineEquivocate {
        /// Conflicting value forwarded to relays.
        relay_value: i64,
    },
}

/// Fault-injection descriptor scoped to a VM index and frame interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmFaultInjection {
    /// Target virtual machine index (`0..3` for TMR, `0..4` for `OM(1)`).
    pub vm_index: u8,
    /// Fault class to inject.
    pub kind: VmFaultKind,
    /// Inclusive first frame where the fault applies.
    pub active_from_frame: u32,
    /// Inclusive last frame where the fault applies.
    pub active_until_frame: u32,
}

impl VmFaultInjection {
    /// Returns `true` when this injection targets `vm` on `frame`.
    #[inline]
    pub const fn applies_to(self, vm: usize, frame: u32) -> bool {
        self.vm_index as usize == vm
            && frame >= self.active_from_frame
            && frame <= self.active_until_frame
            && !matches!(self.kind, VmFaultKind::None)
    }
}

/// Verdict returned after evaluating one multi-VM oracle frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleFrameVerdict {
    /// A majority `2oo3` output was produced; `faulty_vm` names an isolated dissenter.
    Masked {
        /// Majority-agreed value.
        value: i64,
        /// Index of a dissenting VM isolated this round, if any.
        faulty_vm: Option<u8>,
    },
    /// No safe majority existed; quorum latched `FailSafe`.
    FailSafeLatched,
    /// All loyal `OM(1)` VMs converged on the identical agreed vector.
    EquivocationDefeated {
        /// Agreed interactive-consistency vector.
        agreed: [i64; OM1_NODES],
    },
}

/// Pure-safe multi-VM `2oo3`/TMR and Byzantine fault-injection oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TmrVmOracle {
    quorum: QuorumState,
}

impl TmrVmOracle {
    /// Creates a healthy 3-VM oracle under strict fail-safe policy.
    pub const fn new_strict() -> Self {
        let quorum = match QuorumState::new(DegradationPolicy::STRICT) {
            Ok(q) => q,
            Err(_) => panic!("DegradationPolicy::STRICT must be valid"),
        };
        Self { quorum }
    }

    /// Evaluates one `2oo3` TMR frame across 3 VMs with up to two fault injections.
    pub fn step_tmr_frame(
        &mut self,
        frame: u32,
        base_value: i64,
        faults: [Option<VmFaultInjection>; 2],
    ) -> OracleFrameVerdict {
        let mut outputs: [Option<i64>; TMR_CHANNELS] = [Some(base_value); TMR_CHANNELS];
        let mut vm = 0usize;
        while vm < TMR_CHANNELS {
            let mut val = Some(base_value);
            if let Some(inj) = faults[0]
                && inj.applies_to(vm, frame)
            {
                val = apply_tmr_fault(val, inj.kind);
            }
            if let Some(inj) = faults[1]
                && inj.applies_to(vm, frame)
            {
                val = apply_tmr_fault(val, inj.kind);
            }
            outputs[vm] = val;
            vm += 1;
        }
        match vote(&mut self.quorum, outputs) {
            ExactVote::Agreed { value, isolated } => {
                let faulty_vm = ChannelId::TMR
                    .into_iter()
                    .find(|ch| isolated.contains(*ch))
                    .map(|ch| ch.index() as u8);
                OracleFrameVerdict::Masked { value, faulty_vm }
            }
            ExactVote::FailSafe => OracleFrameVerdict::FailSafeLatched,
        }
    }

    /// Evaluates a 4-VM `OM(1)` Byzantine exchange where `faulty_vm` equivocates.
    pub fn evaluate_om1_equivocation(
        true_values: [i64; OM1_NODES],
        faulty_vm: usize,
        lie_value: i64,
        default_value: i64,
    ) -> OracleFrameVerdict {
        if faulty_vm >= OM1_NODES {
            return OracleFrameVerdict::FailSafeLatched;
        }
        let mut vectors = [[default_value; OM1_NODES]; OM1_NODES];
        for (me, out_vec) in vectors.iter_mut().enumerate() {
            if me == faulty_vm {
                continue;
            }
            let mut direct = [None; OM1_NODES];
            let mut relayed = [[None; OM1_NODES]; OM1_NODES];
            for s in 0..OM1_NODES {
                direct[s] = if s == faulty_vm {
                    Some(lie_value.wrapping_add(me as i64))
                } else {
                    Some(true_values[s])
                };
            }
            for (j, row) in relayed.iter_mut().enumerate() {
                if j == faulty_vm {
                    for (s, cell) in row.iter_mut().enumerate() {
                        *cell = if s == faulty_vm {
                            Some(lie_value.wrapping_add(j as i64))
                        } else {
                            Some(lie_value)
                        };
                    }
                } else {
                    for (s, cell) in row.iter_mut().enumerate() {
                        *cell = if s == faulty_vm {
                            Some(lie_value.wrapping_add(j as i64))
                        } else {
                            Some(true_values[s])
                        };
                    }
                }
            }
            *out_vec = om1_vector(me, true_values[me], direct, relayed, default_value);
        }

        // Verify all three loyal VMs agree identically on every entry.
        let mut ref_vec: Option<[i64; OM1_NODES]> = None;
        for (me, vec) in vectors.iter().enumerate() {
            if me == faulty_vm {
                continue;
            }
            match ref_vec {
                None => ref_vec = Some(*vec),
                Some(expected) if expected == *vec => {}
                Some(_) => return OracleFrameVerdict::FailSafeLatched,
            }
        }
        match ref_vec {
            Some(agreed) => OracleFrameVerdict::EquivocationDefeated { agreed },
            None => OracleFrameVerdict::FailSafeLatched,
        }
    }

    /// Returns `true` when the underlying quorum has latched `FailSafe`.
    #[inline]
    pub const fn is_fail_safe(&self) -> bool {
        matches!(self.quorum.mode(), ftmr::quorum::QuorumMode::FailSafe)
    }
}

impl Default for TmrVmOracle {
    fn default() -> Self {
        Self::new_strict()
    }
}

fn apply_tmr_fault(current: Option<i64>, kind: VmFaultKind) -> Option<i64> {
    let val = current?;
    match kind {
        VmFaultKind::None => Some(val),
        VmFaultKind::BitFlip { mask } => Some(val ^ mask),
        VmFaultKind::Silent | VmFaultKind::Crash => None,
        VmFaultKind::Babble => Some(val ^ i64::MIN),
        VmFaultKind::StaleReplay { stale_value } => Some(stale_value),
        VmFaultKind::ByzantineEquivocate { relay_value } => Some(relay_value),
    }
}

/// Strictly monotonic oracle health state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleState {
    /// All replicas healthy and within bounds.
    Nominal = 0,
    /// A single replica fault was masked and isolated.
    Degraded = 1,
    /// Unrecoverable fault or WCET violation; permanently latched fail-closed.
    FailSafe = 2,
}

impl OracleState {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Nominal,
            1 => Self::Degraded,
            _ => Self::FailSafe,
        }
    }
}

/// Lock-free monotonic latch tracking oracle state (`Nominal -> Degraded -> FailSafe`).
pub struct AtomicOracleLatch {
    state: AtomicU8,
}

impl AtomicOracleLatch {
    /// Creates a latch in [`OracleState::Nominal`].
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(OracleState::Nominal as u8),
        }
    }

    /// Reads the current latch state.
    pub fn state(&self) -> OracleState {
        OracleState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Escalates at least to [`OracleState::Degraded`].
    pub fn escalate_degraded(&self) -> OracleState {
        OracleState::from_u8(
            self.state
                .fetch_max(OracleState::Degraded as u8, Ordering::AcqRel)
                .max(OracleState::Degraded as u8),
        )
    }

    /// Permanently latches [`OracleState::FailSafe`].
    pub fn latch_failsafe(&self) -> OracleState {
        OracleState::from_u8(
            self.state
                .fetch_max(OracleState::FailSafe as u8, Ordering::AcqRel)
                .max(OracleState::FailSafe as u8),
        )
    }

    /// Returns `true` when permanently latched in [`OracleState::FailSafe`].
    pub fn is_fail_safe(&self) -> bool {
        self.state() == OracleState::FailSafe
    }
}

impl Default for AtomicOracleLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn tmr_oracle_masks_single_fault_and_isolates_vm() {
        let mut oracle = TmrVmOracle::new_strict();
        let inj = VmFaultInjection {
            vm_index: 1,
            kind: VmFaultKind::BitFlip { mask: 0x0f0f },
            active_from_frame: 0,
            active_until_frame: 0,
        };
        assert_eq!(
            oracle.step_tmr_frame(0, 42, [Some(inj), None]),
            OracleFrameVerdict::Masked {
                value: 42,
                faulty_vm: Some(1),
            }
        );
        assert!(!oracle.is_fail_safe());
    }

    #[test]
    fn tmr_oracle_fails_safe_on_dual_divergent_faults() {
        let mut oracle = TmrVmOracle::new_strict();
        let f0 = VmFaultInjection {
            vm_index: 0,
            kind: VmFaultKind::BitFlip { mask: 1 },
            active_from_frame: 0,
            active_until_frame: 0,
        };
        let f1 = VmFaultInjection {
            vm_index: 1,
            kind: VmFaultKind::Silent,
            active_from_frame: 0,
            active_until_frame: 0,
        };
        assert_eq!(
            oracle.step_tmr_frame(0, 100, [Some(f0), Some(f1)]),
            OracleFrameVerdict::FailSafeLatched
        );
        assert!(oracle.is_fail_safe());
    }

    #[test]
    fn om1_oracle_defeats_single_byzantine_equivocator() {
        let res = TmrVmOracle::evaluate_om1_equivocation([10, 20, 30, 999], 3, 777, -1);
        match res {
            OracleFrameVerdict::EquivocationDefeated { agreed } => {
                assert_eq!(agreed[0..3], [10, 20, 30]);
            }
            other => panic!("unexpected verdict: {other:?}"),
        }
    }
}
