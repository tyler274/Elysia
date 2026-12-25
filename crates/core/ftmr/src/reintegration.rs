//! Deterministic replica execution envelopes, interactive consistency sensor
//! exchange (`OM(1)`), and online SEU reintegration state machine (`DAB-274`).
//!
//! Reuses [`crate::consensus::om1_vector`] and BLAKE3 hashing so replicas
//! seeing the same input frame compute identical state commitments, and a
//! transient SEU-affected replica can re-enter service only after completing
//! scrub, checkpoint verification, and consecutive shadow-agreement frames.

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::FtmrError;
use crate::consensus::{OM1_NODES, om1_vector};

/// Maximum number of reintegrations allowed before a replica is permanently failed.
pub const MAX_REINTEGRATION_LIMIT: u32 = 16;

/// Maximum scrub chunk budget accepted in a single scrub verification step (bytes).
pub const MAX_SCRUB_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// Deterministic input envelope for one lockstepped replica frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameInputs {
    /// Strictly increasing logical frame sequence number.
    pub frame_seq: u64,
    /// Agreed sensor-snapshot digest for this frame.
    pub sensor_digest: [u8; 32],
    /// Monotonic deterministic virtual timestamp (microseconds).
    pub virtual_time_us: u64,
    /// Deterministic per-frame PRNG seed.
    pub rng_seed: u64,
}

impl FrameInputs {
    /// Computes the BLAKE3 domain-separated commitment for this frame envelope.
    pub fn commitment(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"elysia-ftmr-frame-v1");
        h.update(&self.frame_seq.to_le_bytes());
        h.update(&self.sensor_digest);
        h.update(&self.virtual_time_us.to_le_bytes());
        h.update(&self.rng_seed.to_le_bytes());
        *h.finalize().as_bytes()
    }
}

/// Enforces strictly monotonic frame sequences and virtual timestamps for
/// deterministic replica replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeterministicFrameGate {
    next_seq: u64,
    last_time_us: u64,
    last_commitment: [u8; 32],
}

impl DeterministicFrameGate {
    /// Creates a gate expecting `frame_seq == 1` as its first accepted frame.
    pub const fn new() -> Self {
        Self {
            next_seq: 1,
            last_time_us: 0,
            last_commitment: [0u8; 32],
        }
    }

    /// Next expected frame sequence number.
    #[inline]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Commitment digest of the most recently accepted frame.
    #[inline]
    pub const fn last_commitment(&self) -> [u8; 32] {
        self.last_commitment
    }

    /// Accepts `inputs` iff `frame_seq` matches strictly and `virtual_time_us`
    /// does not regress. Returns the BLAKE3 frame commitment.
    pub fn accept(&mut self, inputs: &FrameInputs) -> Result<[u8; 32], FtmrError> {
        if inputs.frame_seq != self.next_seq || inputs.virtual_time_us < self.last_time_us {
            return Err(FtmrError::InsufficientEvidence);
        }
        let next = self
            .next_seq
            .checked_add(1)
            .ok_or(FtmrError::InvalidConfig)?;
        let commit = inputs.commitment();
        self.next_seq = next;
        self.last_time_us = inputs.virtual_time_us;
        self.last_commitment = commit;
        Ok(commit)
    }
}

impl Default for DeterministicFrameGate {
    fn default() -> Self {
        Self::new()
    }
}

/// Interactive consistency sensor exchange built on four-node `OM(1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorExchangeRound {
    /// Agreed sensor vector across all four channels.
    pub agreed: [i64; OM1_NODES],
    /// Commitment digest over the agreed sensor vector.
    pub digest: [u8; 32],
}

impl SensorExchangeRound {
    /// Computes node `me`'s interactive-consistency sensor snapshot using
    /// [`om1_vector`]. With at most one Byzantine sensor/node, all loyal nodes
    /// obtain the exact same `agreed` vector and `digest`.
    pub fn run(
        me: usize,
        own: i64,
        direct: [Option<i64>; OM1_NODES],
        relayed: [[Option<i64>; OM1_NODES]; OM1_NODES],
        default_safe: i64,
    ) -> Result<Self, FtmrError> {
        if me >= OM1_NODES {
            return Err(FtmrError::InvalidConfig);
        }
        let agreed = om1_vector(me, own, direct, relayed, default_safe);
        let mut h = blake3::Hasher::new();
        h.update(b"elysia-ftmr-ic-sensor-v1");
        for val in agreed {
            h.update(&val.to_le_bytes());
        }
        Ok(Self {
            agreed,
            digest: *h.finalize().as_bytes(),
        })
    }
}

/// Online SEU reintegration lifecycle phase of one redundant replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReplicaLifecycle {
    /// Participating normally in voting.
    Healthy = 0,
    /// Experiencing transient discrepancy; under observation.
    Suspect = 1,
    /// Excluded from voting; awaiting memory scrub.
    Isolated = 2,
    /// Scrubbing memory for single-event upsets (`SEU`).
    Scrubbing = 3,
    /// Receiving checkpoint snapshot from healthy quorum.
    Resyncing = 4,
    /// Running in shadow mode accumulating clean-agreement frames.
    Reintegrating = 5,
    /// Absorbing terminal state after exceeding reintegration budget.
    PermanentFail = 6,
}

/// Policy parameters governing online SEU recovery and reintegration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeuReintegrationConfig {
    /// Consecutive clean shadow-agreement frames required before returning to `Healthy`.
    pub required_clean_frames: u32,
    /// Maximum scrub size verified per recovery pass (bytes).
    pub scrub_budget_bytes: usize,
    /// Maximum number of reintegrations permitted before latching `PermanentFail`.
    pub max_reintegrations: u32,
}

impl SeuReintegrationConfig {
    /// Default conservative SEU recovery policy.
    pub const CONSERVATIVE: Self = Self {
        required_clean_frames: 3,
        scrub_budget_bytes: 16 * 1024 * 1024,
        max_reintegrations: 3,
    };

    /// Validates configuration parameters.
    pub const fn validate(&self) -> Result<(), FtmrError> {
        if self.required_clean_frames == 0 {
            return Err(FtmrError::InvalidConfig);
        }
        if self.scrub_budget_bytes == 0 || self.scrub_budget_bytes > MAX_SCRUB_BUDGET_BYTES {
            return Err(FtmrError::InvalidConfig);
        }
        if self.max_reintegrations == 0 || self.max_reintegrations > MAX_REINTEGRATION_LIMIT {
            return Err(FtmrError::InvalidConfig);
        }
        Ok(())
    }
}

/// State machine controlling safe online SEU recovery and replica reintegration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeuReintegrationController {
    cfg: SeuReintegrationConfig,
    phase: ReplicaLifecycle,
    clean_frames: u32,
    reintegration_count: u32,
    quorum_checkpoint: [u8; 32],
}

impl SeuReintegrationController {
    /// Creates a healthy replica controller.
    pub const fn new(cfg: SeuReintegrationConfig) -> Result<Self, FtmrError> {
        if cfg.validate().is_err() {
            return Err(FtmrError::InvalidConfig);
        }
        Ok(Self {
            cfg,
            phase: ReplicaLifecycle::Healthy,
            clean_frames: 0,
            reintegration_count: 0,
            quorum_checkpoint: [0u8; 32],
        })
    }

    /// Current lifecycle phase.
    #[inline]
    pub const fn phase(&self) -> ReplicaLifecycle {
        self.phase
    }

    /// Returns `true` only when the replica may cast active votes.
    #[inline]
    pub const fn voting_eligible(&self) -> bool {
        matches!(self.phase, ReplicaLifecycle::Healthy)
    }

    /// Number of completed reintegrations so far.
    #[inline]
    pub const fn reintegration_count(&self) -> u32 {
        self.reintegration_count
    }

    /// Flags a transient discrepancy on a healthy replica (`Healthy -> Suspect`).
    pub fn mark_suspect(&mut self) -> Result<(), FtmrError> {
        match self.phase {
            ReplicaLifecycle::PermanentFail => Err(FtmrError::FailSafeLatched),
            ReplicaLifecycle::Healthy => {
                self.phase = ReplicaLifecycle::Suspect;
                self.clean_frames = 0;
                Ok(())
            }
            _ => Err(FtmrError::InvalidConfig),
        }
    }

    /// Isolates a `Healthy` or `Suspect` replica from voting.
    ///
    /// If the reintegration budget is exhausted, transitions permanently to
    /// [`ReplicaLifecycle::PermanentFail`].
    pub fn isolate(&mut self) -> ReplicaLifecycle {
        if self.phase == ReplicaLifecycle::PermanentFail {
            return ReplicaLifecycle::PermanentFail;
        }
        self.clean_frames = 0;
        if self.reintegration_count >= self.cfg.max_reintegrations {
            self.phase = ReplicaLifecycle::PermanentFail;
        } else {
            self.phase = ReplicaLifecycle::Isolated;
        }
        self.phase
    }

    /// Begins memory scrub (`Isolated -> Scrubbing`).
    pub fn begin_scrub(&mut self) -> Result<(), FtmrError> {
        match self.phase {
            ReplicaLifecycle::PermanentFail => Err(FtmrError::FailSafeLatched),
            ReplicaLifecycle::Isolated => {
                self.phase = ReplicaLifecycle::Scrubbing;
                Ok(())
            }
            _ => Err(FtmrError::InvalidConfig),
        }
    }

    /// Completes scrub within budget and binds the quorum checkpoint digest
    /// (`Scrubbing -> Resyncing`). Uncorrectable errors latch `PermanentFail`.
    pub fn complete_scrub(
        &mut self,
        scrubbed_bytes: usize,
        uncorrectable_errors: u32,
        quorum_checkpoint: [u8; 32],
    ) -> Result<(), FtmrError> {
        if self.phase == ReplicaLifecycle::PermanentFail {
            return Err(FtmrError::FailSafeLatched);
        }
        if self.phase != ReplicaLifecycle::Scrubbing {
            return Err(FtmrError::InvalidConfig);
        }
        if uncorrectable_errors > 0 {
            self.phase = ReplicaLifecycle::PermanentFail;
            return Err(FtmrError::InsufficientEvidence);
        }
        if scrubbed_bytes == 0 || scrubbed_bytes > self.cfg.scrub_budget_bytes {
            return Err(FtmrError::InsufficientEvidence);
        }
        self.quorum_checkpoint = quorum_checkpoint;
        self.phase = ReplicaLifecycle::Resyncing;
        Ok(())
    }

    /// Verifies that the replica's loaded checkpoint matches the quorum digest
    /// (`Resyncing -> Reintegrating`).
    pub fn verify_checkpoint(&mut self, local_checkpoint: [u8; 32]) -> Result<(), FtmrError> {
        if self.phase == ReplicaLifecycle::PermanentFail {
            return Err(FtmrError::FailSafeLatched);
        }
        if self.phase != ReplicaLifecycle::Resyncing {
            return Err(FtmrError::InvalidConfig);
        }
        if local_checkpoint != self.quorum_checkpoint {
            self.phase = ReplicaLifecycle::Isolated;
            return Err(FtmrError::InsufficientEvidence);
        }
        self.clean_frames = 0;
        self.phase = ReplicaLifecycle::Reintegrating;
        Ok(())
    }

    /// Records one shadow-mode frame comparison during `Reintegrating`.
    ///
    /// Once `required_clean_frames` consecutive matches succeed, re-admits the
    /// replica to `Healthy` and increments `reintegration_count`. Any mismatch
    /// resets progress and sends the replica back to `Isolated` (or
    /// `PermanentFail` if the budget is spent).
    pub fn record_shadow_frame(&mut self, agreed: bool) -> Result<ReplicaLifecycle, FtmrError> {
        if self.phase == ReplicaLifecycle::PermanentFail {
            return Err(FtmrError::FailSafeLatched);
        }
        if self.phase != ReplicaLifecycle::Reintegrating {
            return Err(FtmrError::InvalidConfig);
        }
        if !agreed {
            return Ok(self.isolate());
        }
        self.clean_frames = self.clean_frames.saturating_add(1);
        if self.clean_frames >= self.cfg.required_clean_frames {
            self.reintegration_count = self.reintegration_count.saturating_add(1);
            self.clean_frames = 0;
            self.phase = ReplicaLifecycle::Healthy;
        }
        Ok(self.phase)
    }
}

/// Atomic single-winner transition slot guarding `Isolated -> Scrubbing`.
pub struct AtomicReintGate {
    state: AtomicU8,
}

impl AtomicReintGate {
    /// Creates a gate in the `Isolated` state (`0`).
    #[cfg(not(loom))]
    pub const fn new_isolated() -> Self {
        Self {
            state: AtomicU8::new(ReplicaLifecycle::Isolated as u8),
        }
    }

    /// Creates a gate in the `Isolated` state (`0`, Loom build).
    #[cfg(loom)]
    pub fn new_isolated() -> Self {
        Self {
            state: AtomicU8::new(ReplicaLifecycle::Isolated as u8),
        }
    }

    /// Attempts to claim exclusive ownership of the scrub phase.
    pub fn try_begin_scrub(&self) -> bool {
        self.state
            .compare_exchange(
                ReplicaLifecycle::Isolated as u8,
                ReplicaLifecycle::Scrubbing as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Current raw phase value.
    pub fn raw_phase(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn deterministic_frame_gate_rejects_replay_and_time_regression() {
        let mut gate = DeterministicFrameGate::new();
        let f1 = FrameInputs {
            frame_seq: 1,
            sensor_digest: [0xAB; 32],
            virtual_time_us: 1000,
            rng_seed: 7,
        };
        let c1 = gate.accept(&f1).unwrap();
        assert_eq!(c1, f1.commitment());
        // Replay rejected.
        assert_eq!(gate.accept(&f1), Err(FtmrError::InsufficientEvidence));
        // Time regression rejected.
        let bad_time = FrameInputs {
            frame_seq: 2,
            sensor_digest: [0xAB; 32],
            virtual_time_us: 999,
            rng_seed: 8,
        };
        assert_eq!(gate.accept(&bad_time), Err(FtmrError::InsufficientEvidence));
    }

    #[test]
    fn interactive_consistency_agrees_across_loyal_nodes_with_one_byzantine() {
        // Node 3 is Byzantine and sends conflicting values (100 vs 200 vs 300).
        let true_vals = [10i64, 20, 30, 999];
        let mut rounds = Vec::new();
        for me in 0..3 {
            let mut direct = [None; OM1_NODES];
            let mut relayed = [[None; OM1_NODES]; OM1_NODES];
            for s in 0..3 {
                direct[s] = Some(true_vals[s]);
            }
            direct[3] = Some(100 + me as i64 * 100);
            for (j, row) in relayed.iter_mut().enumerate().take(3) {
                for (slot, &val) in row.iter_mut().zip(true_vals.iter()).take(3) {
                    *slot = Some(val);
                }
                row[3] = Some(100 + j as i64 * 100);
            }
            // Byzantine node 3 lies about source 0 in relay too.
            relayed[3] = [Some(555), Some(20), Some(30), Some(999)];
            rounds.push(SensorExchangeRound::run(me, true_vals[me], direct, relayed, -1).unwrap());
        }
        assert_eq!(rounds[0].agreed, rounds[1].agreed);
        assert_eq!(rounds[1].agreed, rounds[2].agreed);
        assert_eq!(rounds[0].digest, rounds[2].digest);
        assert_eq!(rounds[0].agreed[0..3], [10, 20, 30]);
    }

    #[test]
    fn seu_reintegration_enforces_scrub_checkpoint_shadow_and_cap() {
        let cfg = SeuReintegrationConfig {
            required_clean_frames: 2,
            scrub_budget_bytes: 4096,
            max_reintegrations: 1,
        };
        let mut ctrl = SeuReintegrationController::new(cfg).unwrap();
        let ckpt = [0x42u8; 32];

        ctrl.mark_suspect().unwrap();
        assert!(!ctrl.voting_eligible());
        assert_eq!(ctrl.isolate(), ReplicaLifecycle::Isolated);
        // Skipping scrub must fail closed.
        assert_eq!(ctrl.verify_checkpoint(ckpt), Err(FtmrError::InvalidConfig));
        ctrl.begin_scrub().unwrap();
        ctrl.complete_scrub(4096, 0, ckpt).unwrap();
        // Mismatched checkpoint drops back to Isolated.
        assert_eq!(
            ctrl.verify_checkpoint([0x00; 32]),
            Err(FtmrError::InsufficientEvidence)
        );
        assert_eq!(ctrl.phase(), ReplicaLifecycle::Isolated);
        ctrl.begin_scrub().unwrap();
        ctrl.complete_scrub(2048, 0, ckpt).unwrap();
        ctrl.verify_checkpoint(ckpt).unwrap();
        assert_eq!(
            ctrl.record_shadow_frame(true),
            Ok(ReplicaLifecycle::Reintegrating)
        );
        assert_eq!(
            ctrl.record_shadow_frame(true),
            Ok(ReplicaLifecycle::Healthy)
        );
        assert!(ctrl.voting_eligible());
        assert_eq!(ctrl.reintegration_count(), 1);

        // Second fault exceeds max_reintegrations=1 -> absorbing PermanentFail.
        assert_eq!(ctrl.isolate(), ReplicaLifecycle::PermanentFail);
        assert_eq!(ctrl.begin_scrub(), Err(FtmrError::FailSafeLatched));
    }

    #[test]
    fn seu_uncorrectable_scrub_error_latches_permanent_fail() {
        let mut ctrl =
            SeuReintegrationController::new(SeuReintegrationConfig::CONSERVATIVE).unwrap();
        assert_eq!(ctrl.isolate(), ReplicaLifecycle::Isolated);
        ctrl.begin_scrub().unwrap();
        assert_eq!(
            ctrl.complete_scrub(1024, 1, [0u8; 32]),
            Err(FtmrError::InsufficientEvidence)
        );
        assert_eq!(ctrl.phase(), ReplicaLifecycle::PermanentFail);
    }
}
