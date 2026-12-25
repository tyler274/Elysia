//! Hardware lockstep (`DCLS`/Split-Lock), safety-island windowed watchdog,
//! and dissimilar `COM/MON` execution gate (`DAB-283`).
//!
//! All state machines are pure-safe `#![no_std]` models with absorbing
//! fault-latched safe states: once a comparator mismatch, watchdog violation,
//! or safety latch trip occurs, actuator enable is permanently withdrawn until
//! a fresh controller instance models a full hardware reset.

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::FtmrError;
use crate::inexact::{ComMonComparator, ComMonVerdict, InexactConfig, Tolerance};

/// Maximum allowed pipeline stagger cycles between primary and shadow cores.
pub const MAX_STAGGER_CYCLES: u8 = 4;

/// Maximum consecutive lockstep mismatches allowed before latching fault.
pub const MAX_MISMATCH_THRESHOLD: u8 = 8;

/// Operating mode of a dual-core lockstep (`DCLS`) island.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockstepMode {
    /// Both cores execute the same instruction stream with delayed compare.
    Lockstep,
    /// Cores run independent workloads (only permitted if policy allows).
    Split,
    /// Absorbing comparator fault state; actuator enable withdrawn.
    FaultLatched,
}

/// Configuration for [`LockstepController`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockstepConfig {
    /// Consecutive mismatch cycles tolerated before entering `FaultLatched`.
    pub max_mismatch_cycles: u8,
    /// Configured shadow-core stagger delay in cycles (`0..=MAX_STAGGER_CYCLES`).
    pub stagger_cycles: u8,
    /// Whether `Lockstep -> Split` transitions are permitted by safety policy.
    pub allow_split_transition: bool,
}

impl LockstepConfig {
    /// Strict safety configuration: single mismatch trips, split forbidden.
    pub const STRICT: Self = Self {
        max_mismatch_cycles: 1,
        stagger_cycles: 2,
        allow_split_transition: false,
    };

    /// Validates configuration bounds.
    pub const fn validate(&self) -> Result<(), FtmrError> {
        if self.max_mismatch_cycles == 0 || self.max_mismatch_cycles > MAX_MISMATCH_THRESHOLD {
            return Err(FtmrError::InvalidConfig);
        }
        if self.stagger_cycles > MAX_STAGGER_CYCLES {
            return Err(FtmrError::InvalidConfig);
        }
        Ok(())
    }
}

/// Pure-safe controller modeling dual-core lockstep (`DCLS`) / Split-Lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockstepController {
    cfg: LockstepConfig,
    mode: LockstepMode,
    consecutive_mismatches: u8,
    total_cycles: u64,
    total_mismatches: u64,
}

impl LockstepController {
    /// Creates a controller starting in [`LockstepMode::Lockstep`].
    pub const fn new(cfg: LockstepConfig) -> Result<Self, FtmrError> {
        if cfg.validate().is_err() {
            return Err(FtmrError::InvalidConfig);
        }
        Ok(Self {
            cfg,
            mode: LockstepMode::Lockstep,
            consecutive_mismatches: 0,
            total_cycles: 0,
            total_mismatches: 0,
        })
    }

    /// Current operating mode.
    #[inline]
    pub const fn mode(&self) -> LockstepMode {
        self.mode
    }

    /// Returns `true` while lockstep comparator output authorizes actuation.
    #[inline]
    pub const fn actuator_enabled(&self) -> bool {
        matches!(self.mode, LockstepMode::Lockstep)
    }

    /// Total cycles evaluated by the comparator.
    #[inline]
    pub const fn total_cycles(&self) -> u64 {
        self.total_cycles
    }

    /// Total mismatch cycles observed.
    #[inline]
    pub const fn total_mismatches(&self) -> u64 {
        self.total_mismatches
    }

    /// Evaluates one cycle's primary and shadow execution signatures.
    ///
    /// Returns the resulting [`LockstepMode`]. Once [`LockstepMode::FaultLatched`]
    /// is entered, it is absorbing.
    pub fn step_cycle(&mut self, primary_sig: u64, shadow_sig: u64) -> LockstepMode {
        if self.mode == LockstepMode::FaultLatched {
            return LockstepMode::FaultLatched;
        }
        self.total_cycles = self.total_cycles.saturating_add(1);
        if self.mode != LockstepMode::Lockstep {
            return self.mode;
        }
        if primary_sig == shadow_sig {
            self.consecutive_mismatches = 0;
        } else {
            self.total_mismatches = self.total_mismatches.saturating_add(1);
            self.consecutive_mismatches = self.consecutive_mismatches.saturating_add(1);
            if self.consecutive_mismatches >= self.cfg.max_mismatch_cycles {
                self.mode = LockstepMode::FaultLatched;
            }
        }
        self.mode
    }

    /// Requests transitioning from `Lockstep` to `Split` mode.
    pub fn enter_split(&mut self) -> Result<(), FtmrError> {
        if self.mode == LockstepMode::FaultLatched {
            return Err(FtmrError::FailSafeLatched);
        }
        if !self.cfg.allow_split_transition {
            return Err(FtmrError::InvalidConfig);
        }
        self.mode = LockstepMode::Split;
        self.consecutive_mismatches = 0;
        Ok(())
    }

    /// Requests re-entering `Lockstep` from `Split` mode after hardware resync.
    pub fn return_to_lockstep(
        &mut self,
        resync_sig_a: u64,
        resync_sig_b: u64,
    ) -> Result<(), FtmrError> {
        if self.mode == LockstepMode::FaultLatched {
            return Err(FtmrError::FailSafeLatched);
        }
        if resync_sig_a != resync_sig_b {
            self.mode = LockstepMode::FaultLatched;
            return Err(FtmrError::InsufficientEvidence);
        }
        self.mode = LockstepMode::Lockstep;
        self.consecutive_mismatches = 0;
        Ok(())
    }
}

/// State of the safety-island windowed watchdog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatchdogState {
    /// Armed and accepting heartbeats strictly inside `[min_us, max_us]`.
    Armed,
    /// Absorbing tripped state (late timeout, early kick, or bad token).
    Tripped,
}

/// Windowed challenge-response watchdog running on an independent safety island.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyIslandWatchdog {
    min_interval_us: u64,
    max_window_us: u64,
    last_kick_us: u64,
    expected_token: u64,
    state: WatchdogState,
}

impl SafetyIslandWatchdog {
    /// Constructs a new armed watchdog.
    pub const fn new(
        min_interval_us: u64,
        max_window_us: u64,
        initial_time_us: u64,
        initial_token: u64,
    ) -> Result<Self, FtmrError> {
        if max_window_us == 0 || min_interval_us >= max_window_us {
            return Err(FtmrError::InvalidConfig);
        }
        Ok(Self {
            min_interval_us,
            max_window_us,
            last_kick_us: initial_time_us,
            expected_token: initial_token,
            state: WatchdogState::Armed,
        })
    }

    /// Current watchdog state.
    #[inline]
    pub const fn state(&self) -> WatchdogState {
        self.state
    }

    /// Expected challenge token for the next valid heartbeat.
    #[inline]
    pub const fn expected_token(&self) -> u64 {
        self.expected_token
    }

    /// Validates a heartbeat arriving at `now_us` with challenge `token`.
    ///
    /// Rejects non-monotonic timestamps, early spam (`dt < min_interval_us`),
    /// late timeouts (`dt > max_window_us`), and mismatched tokens, latching
    /// [`WatchdogState::Tripped`].
    pub fn kick(&mut self, now_us: u64, token: u64) -> WatchdogState {
        if self.state == WatchdogState::Tripped {
            return WatchdogState::Tripped;
        }
        let Some(dt) = now_us.checked_sub(self.last_kick_us) else {
            self.state = WatchdogState::Tripped;
            return WatchdogState::Tripped;
        };
        if dt < self.min_interval_us || dt > self.max_window_us || token != self.expected_token {
            self.state = WatchdogState::Tripped;
            return WatchdogState::Tripped;
        }
        self.last_kick_us = now_us;
        self.expected_token = self
            .expected_token
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(1);
        WatchdogState::Armed
    }

    /// Checks whether the watchdog has expired as of `now_us`.
    pub fn poll_deadline(&mut self, now_us: u64) -> WatchdogState {
        if self.state == WatchdogState::Tripped {
            return WatchdogState::Tripped;
        }
        match now_us.checked_sub(self.last_kick_us) {
            Some(dt) if dt <= self.max_window_us => WatchdogState::Armed,
            _ => {
                self.state = WatchdogState::Tripped;
                WatchdogState::Tripped
            }
        }
    }
}

/// Concurrent monotonic safety-island actuator-enable latch.
///
/// State `0` means `Armed` (actuator enabled); state `1` means `Tripped`
/// (permanently disabled until hardware reset).
pub struct AtomicSafetyLatch {
    state: AtomicU8,
}

impl AtomicSafetyLatch {
    /// Creates an armed latch.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Creates an armed latch (Loom build).
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Returns `true` if the latch is still armed and actuation is permitted.
    #[inline]
    pub fn is_armed(&self) -> bool {
        self.state.load(Ordering::Acquire) == 0
    }

    /// Permanently trips the safety latch. Returns `true` for the first caller
    /// that moved the latch from `Armed` to `Tripped`.
    #[inline]
    pub fn trip(&self) -> bool {
        self.state.swap(1, Ordering::AcqRel) == 0
    }
}

impl Default for AtomicSafetyLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Execution-diversity profile describing one lane of a dissimilar `COM/MON` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LaneProfile {
    /// Compiler / toolchain identifier (for example `0 = rustc-llvm`, `1 = gcc`).
    pub compiler_id: u16,
    /// Instruction-set family identifier (for example `0 = x86_64`, `1 = aarch64`, `2 = riscv64`).
    pub isa_family: u8,
}

/// Dissimilar `COM/MON` comparator wrapper enforcing hardware/toolchain diversity.
///
/// Wraps [`ComMonComparator`] and refuses to construct a pair whose `COM` and
/// `MON` lanes share identical `compiler_id` or `isa_family`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DissimilarComMon {
    com_profile: LaneProfile,
    mon_profile: LaneProfile,
    comparator: ComMonComparator,
    latched_fail_safe: bool,
}

impl DissimilarComMon {
    /// Builds a dissimilar `COM/MON` gate.
    ///
    /// Rejects homogeneous pairs where `com_profile.compiler_id == mon_profile.compiler_id`
    /// or `com_profile.isa_family == mon_profile.isa_family`.
    pub fn new(
        com_profile: LaneProfile,
        mon_profile: LaneProfile,
        tol: Tolerance,
        persistence: u32,
    ) -> Result<Self, FtmrError> {
        if com_profile.compiler_id == mon_profile.compiler_id
            || com_profile.isa_family == mon_profile.isa_family
        {
            return Err(FtmrError::InvalidConfig);
        }
        let comparator = ComMonComparator::new(InexactConfig {
            tolerance: tol,
            persistence,
        })?;
        Ok(Self {
            com_profile,
            mon_profile,
            comparator,
            latched_fail_safe: false,
        })
    }

    /// Returns `com` and `mon` execution diversity profiles.
    #[inline]
    pub const fn profiles(&self) -> (LaneProfile, LaneProfile) {
        (self.com_profile, self.mon_profile)
    }

    /// Returns `true` once the comparator has latched safe-stop.
    #[inline]
    pub const fn is_fail_safe(&self) -> bool {
        self.latched_fail_safe
    }

    /// Evaluates one paired `(com_value, mon_value)` sample.
    pub fn compare(&mut self, com_value: i64, mon_value: i64) -> ComMonVerdict {
        if self.latched_fail_safe {
            return ComMonVerdict::FailSafe;
        }
        let verdict = self.comparator.compare(Some(com_value), Some(mon_value));
        if verdict == ComMonVerdict::FailSafe {
            self.latched_fail_safe = true;
        }
        verdict
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn lockstep_mismatch_latches_and_blocks_split_and_resync() {
        let mut ls = LockstepController::new(LockstepConfig::STRICT).unwrap();
        assert!(ls.actuator_enabled());
        assert_eq!(ls.step_cycle(0x11, 0x11), LockstepMode::Lockstep);
        assert_eq!(ls.step_cycle(0x11, 0x22), LockstepMode::FaultLatched);
        assert!(!ls.actuator_enabled());
        // Absorbing: matching signatures never clear FaultLatched.
        assert_eq!(ls.step_cycle(0x33, 0x33), LockstepMode::FaultLatched);
        assert_eq!(ls.enter_split(), Err(FtmrError::FailSafeLatched));
        assert_eq!(ls.return_to_lockstep(1, 1), Err(FtmrError::FailSafeLatched));
    }

    #[test]
    fn split_lock_requires_policy_and_matching_resync() {
        let cfg = LockstepConfig {
            max_mismatch_cycles: 2,
            stagger_cycles: 2,
            allow_split_transition: true,
        };
        let mut ls = LockstepController::new(cfg).unwrap();
        ls.enter_split().unwrap();
        assert_eq!(ls.mode(), LockstepMode::Split);
        assert_eq!(ls.return_to_lockstep(7, 7), Ok(()));
        assert_eq!(ls.mode(), LockstepMode::Lockstep);
        ls.enter_split().unwrap();
        assert_eq!(
            ls.return_to_lockstep(7, 8),
            Err(FtmrError::InsufficientEvidence)
        );
        assert_eq!(ls.mode(), LockstepMode::FaultLatched);
    }

    #[test]
    fn watchdog_enforces_window_and_challenge_token() {
        let mut wd = SafetyIslandWatchdog::new(10, 100, 1000, 42).unwrap();
        let tok0 = wd.expected_token();
        assert_eq!(wd.kick(1050, tok0), WatchdogState::Armed);
        // Too early (dt = 5 < 10) trips permanently.
        let tok1 = wd.expected_token();
        assert_eq!(wd.kick(1055, tok1), WatchdogState::Tripped);
        assert_eq!(wd.poll_deadline(1060), WatchdogState::Tripped);

        let mut wd2 = SafetyIslandWatchdog::new(10, 100, 0, 7).unwrap();
        assert_eq!(wd2.poll_deadline(101), WatchdogState::Tripped);
        assert_eq!(wd2.kick(105, 7), WatchdogState::Tripped);
    }

    #[test]
    fn dissimilar_com_mon_rejects_homogeneous_pairs() {
        let p0 = LaneProfile {
            compiler_id: 0,
            isa_family: 0,
        };
        let same_isa = LaneProfile {
            compiler_id: 1,
            isa_family: 0,
        };
        let diverse = LaneProfile {
            compiler_id: 1,
            isa_family: 1,
        };
        let tol = Tolerance {
            absolute: 5,
            relative_ppm: 0,
        };
        assert_eq!(
            DissimilarComMon::new(p0, p0, tol, 2),
            Err(FtmrError::InvalidConfig)
        );
        assert_eq!(
            DissimilarComMon::new(p0, same_isa, tol, 2),
            Err(FtmrError::InvalidConfig)
        );
        let mut gate = DissimilarComMon::new(p0, diverse, tol, 2).unwrap();
        assert_eq!(gate.compare(100, 102), ComMonVerdict::Pass { value: 100 });
        assert_eq!(
            gate.compare(100, 200),
            ComMonVerdict::Suspect { consecutive: 1 }
        );
        assert_eq!(gate.compare(100, 200), ComMonVerdict::FailSafe);
        assert!(gate.is_fail_safe());
        assert_eq!(gate.compare(100, 100), ComMonVerdict::FailSafe);
    }
}
