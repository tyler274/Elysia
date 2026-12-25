//! Deterministic multi-core partitioning (`AMP` / `BMP` / `SMP` tuMP).
//!
//! Time-Unified Multi-Processing (tuMP) aligns cores to shared major/minor frame
//! boundaries (`rt::multicore::MultiCoreSchedule`) while validating per-domain
//! core binding, spatial isolation for safety cores, and inter-core release skew.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

use rt::cache_partition::Criticality;
use rt::multicore::{CoreBinding, CoreMask, MAX_CORES, MultiCoreSchedule};
use rt::partition::PartitionId;

/// Maximum number of partition domain descriptors accepted in one validation pass.
pub const MAX_DOMAIN_DESCRIPTORS: usize = 32;

/// Maximum allowed inter-core MIF release skew in nanoseconds (1 ms).
pub const MAX_TUMP_SKEW_NS: u64 = 1_000_000;

/// Multi-core partition execution architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PartitionArch {
    /// Asymmetric Multi-Processing: one exclusive core across the entire MAF.
    Amp,
    /// Bound Multi-Processing: fixed core set across all windows.
    Bmp,
    /// Time-Unified Symmetric Multi-Processing: migration confined to declared cores.
    SmpTuMp,
}

impl PartitionArch {
    /// Returns the matching [`CoreBinding`] used by [`MultiCoreSchedule`].
    #[inline]
    pub const fn to_core_binding(self) -> CoreBinding {
        match self {
            Self::Amp => CoreBinding::Amp,
            Self::Bmp => CoreBinding::Bmp,
            Self::SmpTuMp => CoreBinding::Smp,
        }
    }
}

/// Global policy governing tuMP schedule validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TuMpModeConfig {
    /// Maximum tolerated inter-core release skew at a MIF boundary (`1..=MAX_TUMP_SKEW_NS`).
    pub max_skew_ns: u64,
    /// Whether every MIF boundary requires a synchronized arrival barrier.
    pub global_sync_barrier: bool,
    /// Whether `Safety` domains must occupy cores disjoint from every other domain.
    pub require_disjoint_safety_cores: bool,
    /// Whether `SmpTuMp` domains may change core subsets between windows.
    pub allow_dynamic_migration: bool,
}

impl TuMpModeConfig {
    /// Strict AMC 20-193 default policy (10 us skew, barrier on, disjoint safety cores).
    pub const STRICT: Self = Self {
        max_skew_ns: 10_000,
        global_sync_barrier: true,
        require_disjoint_safety_cores: true,
        allow_dynamic_migration: false,
    };

    /// Validates configuration bounds.
    pub const fn validate(self) -> Result<Self, TuMpError> {
        if self.max_skew_ns == 0 || self.max_skew_ns > MAX_TUMP_SKEW_NS {
            return Err(TuMpError::InvalidConfig);
        }
        Ok(self)
    }
}

/// Declared resource and execution envelope for one partition domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionDomainDescriptor {
    /// Partition identifier matching schedule windows.
    pub partition: PartitionId,
    /// Execution architecture (`Amp`, `Bmp`, or `SmpTuMp`).
    pub arch: PartitionArch,
    /// Safety criticality classification.
    pub criticality: Criticality,
    /// Permitted core mask for this domain.
    pub cores: CoreMask,
    /// Assigned cache CLOS id (validated by AMC 20-193 registry).
    pub clos_id: u16,
    /// Per-period DRAM bandwidth budget (transactions per MIF).
    pub bandwidth_budget: u64,
    /// Worst-case execution time inside one window, in nanoseconds.
    pub wcet_ns: u64,
    /// Window deadline (upper bound on `wcet_ns + interference_ns`), in nanoseconds.
    pub deadline_ns: u64,
    /// Declared upper bound on cross-core interference delay, in nanoseconds.
    pub interference_ceiling_ns: u64,
}

/// Validation failure returned by [`TuMpScheduleValidator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TuMpError {
    /// Invalid configuration or empty descriptor set.
    InvalidConfig,
    /// Too many domain descriptors (`> MAX_DOMAIN_DESCRIPTORS`).
    CapacityExceeded,
    /// Duplicate `PartitionId` in the descriptor list.
    DuplicatePartition,
    /// Declared core mask is empty or violates architecture rules (`Amp` != 1 core).
    InvalidCoreMask,
    /// Two domains violate spatial isolation (AMP overlap or disjoint safety cores).
    CoreOverlapViolation,
    /// Schedule window references an undeclared partition.
    UnknownPartition,
    /// Schedule window binding does not match descriptor [`PartitionArch`].
    BindingMismatch,
    /// Schedule window executes outside the partition's declared core mask.
    CoreOutOfDomain,
    /// `Bmp` or static `SmpTuMp` window changed its core set across windows.
    MigrationDisallowed,
    /// Window duration is shorter than declared `wcet_ns`.
    WcetExceedsWindow,
    /// Observed MIF release skew exceeded `max_skew_ns`.
    SkewExceeded,
}

/// Validated tuMP deployment summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TuMpScheduleValidator {
    config: TuMpModeConfig,
    domain_count: usize,
    safety_core_mask: CoreMask,
    amp_core_mask: CoreMask,
    all_assigned_mask: CoreMask,
}

impl TuMpScheduleValidator {
    /// Validates `descriptors` against `schedule` under `config`.
    pub fn validate(
        config: TuMpModeConfig,
        schedule: &MultiCoreSchedule,
        descriptors: &[PartitionDomainDescriptor],
    ) -> Result<Self, TuMpError> {
        let cfg = config.validate()?;
        if descriptors.is_empty() {
            return Err(TuMpError::InvalidConfig);
        }
        if descriptors.len() > MAX_DOMAIN_DESCRIPTORS {
            return Err(TuMpError::CapacityExceeded);
        }

        let mut safety_mask = CoreMask(0);
        let mut amp_mask = CoreMask(0);
        let mut all_mask = CoreMask(0);

        for (i, d) in descriptors.iter().enumerate() {
            if d.cores.is_empty() {
                return Err(TuMpError::InvalidCoreMask);
            }
            if d.arch == PartitionArch::Amp && d.cores.len() != 1 {
                return Err(TuMpError::InvalidCoreMask);
            }
            if d.wcet_ns > d.deadline_ns {
                return Err(TuMpError::InvalidConfig);
            }

            // Duplicate partition ID check.
            for prev in &descriptors[..i] {
                if prev.partition == d.partition {
                    return Err(TuMpError::DuplicatePartition);
                }
            }

            // AMP cores are exclusive across the entire system.
            if d.arch == PartitionArch::Amp {
                if all_mask.intersects(d.cores) {
                    return Err(TuMpError::CoreOverlapViolation);
                }
                amp_mask = CoreMask(amp_mask.0 | d.cores.0);
            } else if amp_mask.intersects(d.cores) {
                return Err(TuMpError::CoreOverlapViolation);
            }

            // Optional strict spatial separation for all Safety domains.
            if cfg.require_disjoint_safety_cores {
                if d.criticality == Criticality::Safety {
                    if all_mask.intersects(d.cores) {
                        return Err(TuMpError::CoreOverlapViolation);
                    }
                    safety_mask = CoreMask(safety_mask.0 | d.cores.0);
                } else if safety_mask.intersects(d.cores) {
                    return Err(TuMpError::CoreOverlapViolation);
                }
            } else if d.criticality == Criticality::Safety {
                safety_mask = CoreMask(safety_mask.0 | d.cores.0);
            }

            all_mask = CoreMask(all_mask.0 | d.cores.0);
        }

        // Verify every schedule window matches its domain descriptor.
        for w in schedule.windows() {
            let Some(desc) = descriptors.iter().find(|d| d.partition == w.partition) else {
                return Err(TuMpError::UnknownPartition);
            };
            if w.binding != desc.arch.to_core_binding() {
                return Err(TuMpError::BindingMismatch);
            }
            if (w.cores.0 & !desc.cores.0) != 0 {
                return Err(TuMpError::CoreOutOfDomain);
            }
            if (desc.arch == PartitionArch::Bmp
                || (desc.arch == PartitionArch::SmpTuMp && !cfg.allow_dynamic_migration))
                && w.cores != desc.cores
            {
                return Err(TuMpError::MigrationDisallowed);
            }
            let duration = w.end_ns.saturating_sub(w.start_ns);
            if desc.wcet_ns > duration {
                return Err(TuMpError::WcetExceedsWindow);
            }
        }

        Ok(Self {
            config: cfg,
            domain_count: descriptors.len(),
            safety_core_mask: safety_mask,
            amp_core_mask: amp_mask,
            all_assigned_mask: all_mask,
        })
    }

    /// Checks whether an observed inter-core release skew stays within budget.
    #[inline]
    pub const fn check_skew(&self, observed_skew_ns: u64) -> Result<(), TuMpError> {
        if observed_skew_ns > self.config.max_skew_ns {
            Err(TuMpError::SkewExceeded)
        } else {
            Ok(())
        }
    }

    /// Returns the number of validated domain descriptors.
    #[inline]
    pub const fn domain_count(&self) -> usize {
        self.domain_count
    }

    /// Returns the union mask of all `Safety`-critical cores.
    #[inline]
    pub const fn safety_core_mask(&self) -> CoreMask {
        self.safety_core_mask
    }

    /// Returns the union mask of all exclusive `Amp` cores.
    #[inline]
    pub const fn amp_core_mask(&self) -> CoreMask {
        self.amp_core_mask
    }

    /// Returns the union mask of all cores assigned to any domain.
    #[inline]
    pub const fn all_assigned_mask(&self) -> CoreMask {
        self.all_assigned_mask
    }

    /// Returns whether global MIF barrier synchronization is required.
    #[inline]
    pub const fn requires_global_barrier(&self) -> bool {
        self.config.global_sync_barrier
    }
}

/// Result of one core arriving at an [`AtomicTuMpPhase`] MIF barrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhaseOutcome {
    /// Core recorded; waiting for remaining cores in `required_mask`.
    Waiting {
        /// Current barrier generation.
        generation: u32,
        /// Mask of cores that have arrived in this generation.
        arrived_mask: u32,
    },
    /// Last required core arrived and atomically advanced the generation.
    Released {
        /// Newly opened barrier generation.
        next_gen: u32,
    },
    /// Core had already arrived in the current generation.
    AlreadyArrived,
    /// Core index is outside `0..MAX_CORES` or not in `required_mask`.
    InvalidCore,
}

/// Lock-free single-word tuMP MIF phase barrier packing `(generation: u32, arrived_mask: u32)`.
pub struct AtomicTuMpPhase {
    state: AtomicU64,
}

impl AtomicTuMpPhase {
    /// Creates a new barrier at generation `0` with no arrived cores.
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Records `core` arriving for the current generation against `required_mask`.
    ///
    /// Exactly one thread wins the release edge and observes [`PhaseOutcome::Released`].
    pub fn try_arrive_core(&self, core: usize, required_mask: CoreMask) -> PhaseOutcome {
        if core >= MAX_CORES || required_mask.is_empty() {
            return PhaseOutcome::InvalidCore;
        }
        let bit = 1u32 << core;
        if (required_mask.0 & bit) == 0 {
            return PhaseOutcome::InvalidCore;
        }
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let generation = (cur >> 32) as u32;
            let mask = cur as u32;
            if (mask & bit) != 0 {
                return PhaseOutcome::AlreadyArrived;
            }
            let updated_mask = mask | bit;
            let (next_val, outcome) = if (updated_mask & required_mask.0) == required_mask.0 {
                let next_gen = generation.wrapping_add(1);
                (
                    u64::from(next_gen) << 32,
                    PhaseOutcome::Released { next_gen },
                )
            } else {
                (
                    (u64::from(generation) << 32) | u64::from(updated_mask),
                    PhaseOutcome::Waiting {
                        generation,
                        arrived_mask: updated_mask,
                    },
                )
            };
            match self.state.compare_exchange_weak(
                cur,
                next_val,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return outcome,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the current barrier generation.
    pub fn generation(&self) -> u32 {
        (self.state.load(Ordering::Acquire) >> 32) as u32
    }
}

impl Default for AtomicTuMpPhase {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use rt::multicore::{CoreWindow, MultiCoreSchedule};

    fn desc(
        id: u16,
        arch: PartitionArch,
        criticality: Criticality,
        cores: u32,
        wcet_ns: u64,
        deadline_ns: u64,
    ) -> PartitionDomainDescriptor {
        PartitionDomainDescriptor {
            partition: PartitionId(id),
            arch,
            criticality,
            cores: CoreMask(cores),
            clos_id: id,
            bandwidth_budget: 100,
            wcet_ns,
            deadline_ns,
            interference_ceiling_ns: deadline_ns.saturating_sub(wcet_ns),
        }
    }

    #[test]
    fn strict_tump_accepts_disjoint_amp_bmp_and_smp() {
        let windows = [
            CoreWindow {
                partition: PartitionId(1),
                binding: CoreBinding::Amp,
                cores: CoreMask(0b0001),
                start_ns: 0,
                end_ns: 1_000_000,
            },
            CoreWindow {
                partition: PartitionId(2),
                binding: CoreBinding::Bmp,
                cores: CoreMask(0b0110),
                start_ns: 0,
                end_ns: 1_000_000,
            },
            CoreWindow {
                partition: PartitionId(3),
                binding: CoreBinding::Smp,
                cores: CoreMask(0b1000),
                start_ns: 0,
                end_ns: 1_000_000,
            },
        ];
        let sched = MultiCoreSchedule::new(1_000_000, 4, &[0], &windows).unwrap();
        let descs = [
            desc(
                1,
                PartitionArch::Amp,
                Criticality::Safety,
                0b0001,
                200_000,
                1_000_000,
            ),
            desc(
                2,
                PartitionArch::Bmp,
                Criticality::BestEffort,
                0b0110,
                300_000,
                1_000_000,
            ),
            desc(
                3,
                PartitionArch::SmpTuMp,
                Criticality::BestEffort,
                0b1000,
                400_000,
                1_000_000,
            ),
        ];
        let v = TuMpScheduleValidator::validate(TuMpModeConfig::STRICT, &sched, &descs).unwrap();
        assert_eq!(v.domain_count(), 3);
        assert_eq!(v.safety_core_mask(), CoreMask(0b0001));
        assert_eq!(v.amp_core_mask(), CoreMask(0b0001));
        assert_eq!(v.check_skew(5_000), Ok(()));
        assert_eq!(v.check_skew(20_000), Err(TuMpError::SkewExceeded));
    }

    #[test]
    fn amp_rejects_overlap_and_multi_core_mask() {
        let sched = MultiCoreSchedule::new(1_000, 2, &[0], &[]).unwrap();
        let bad_multi = [desc(
            1,
            PartitionArch::Amp,
            Criticality::Safety,
            0b11,
            100,
            1_000,
        )];
        assert_eq!(
            TuMpScheduleValidator::validate(TuMpModeConfig::STRICT, &sched, &bad_multi),
            Err(TuMpError::InvalidCoreMask)
        );
        let overlap = [
            desc(1, PartitionArch::Amp, Criticality::Safety, 0b01, 100, 1_000),
            desc(
                2,
                PartitionArch::Bmp,
                Criticality::BestEffort,
                0b11,
                100,
                1_000,
            ),
        ];
        assert_eq!(
            TuMpScheduleValidator::validate(TuMpModeConfig::STRICT, &sched, &overlap),
            Err(TuMpError::CoreOverlapViolation)
        );
    }

    #[test]
    fn phase_barrier_releases_once_per_generation() {
        let phase = AtomicTuMpPhase::new();
        let req = CoreMask(0b011);
        assert_eq!(
            phase.try_arrive_core(0, req),
            PhaseOutcome::Waiting {
                generation: 0,
                arrived_mask: 0b001,
            }
        );
        assert_eq!(phase.try_arrive_core(0, req), PhaseOutcome::AlreadyArrived);
        assert_eq!(phase.try_arrive_core(2, req), PhaseOutcome::InvalidCore);
        assert_eq!(
            phase.try_arrive_core(1, req),
            PhaseOutcome::Released { next_gen: 1 }
        );
        assert_eq!(phase.generation(), 1);
    }
}
