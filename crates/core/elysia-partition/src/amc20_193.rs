//! AMC 20-193 / CAST-32A shared-resource interference mitigation registry and
//! fail-closed admission gate.
//!
//! Tracks hardware and software mitigations across shared multi-core resources
//! (caches, DRAM bus, memory controller, interconnect, PCIe, IRQ controller,
//! DMA engine), checks safety CLOS disjointness against `rt::cache_partition`,
//! checks DRAM bandwidth admission against `rt::memguard`, and accumulates
//! overflow-checked worst-case interference delays per safety domain.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

use rt::cache_partition::{CatCapabilities, CatPlan, CatRequest, Criticality};
use rt::memguard::{CoreBudget, MemGuardConfig};
use rt::multicore::CoreMask;
use rt::partition::PartitionId;

use crate::tump::PartitionDomainDescriptor;

/// Maximum number of shared-resource interference channels tracked in one registry.
pub const MAX_INTERFERENCE_CHANNELS: usize = 32;

/// Maximum number of distinct CLOS masks checked for disjointness.
pub const MAX_CLOS_ENTRIES: usize = 16;

/// Shared hardware resource class modeled under AMC 20-193.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SharedResourceKind {
    /// Shared L2 cache slice.
    L2Cache,
    /// Shared L3 / last-level cache.
    L3Cache,
    /// Shared DRAM data/command bus.
    DramBus,
    /// Shared memory controller queue.
    MemoryController,
    /// On-chip coherent interconnect / ring / fabric.
    Interconnect,
    /// Shared PCIe root complex / switch.
    PcieRoot,
    /// Shared interrupt controller / distributor.
    InterruptController,
    /// Shared DMA engine / IOMMU translation cache.
    DmaEngine,
}

/// Mitigation mechanism applied to a shared resource interference channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MitigationStrategy {
    /// Hardware partitioning (e.g., CAT way masks, MBA, dedicated IOMMU domain).
    HardwarePartitioned,
    /// Software page colouring or scratchpad isolation.
    SoftwareColoured,
    /// Temporal multiplexing aligned to MIF boundaries.
    TimeMultiplexed,
    /// PMU-enforced bandwidth regulation (MemGuard).
    BandwidthRegulated,
    /// No mitigation active (always rejected on shared safety cores).
    Disabled,
}

/// One registered shared-resource interference channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterferenceChannel {
    /// Resource kind.
    pub resource: SharedResourceKind,
    /// Cores that can contend on this resource.
    pub contenders: CoreMask,
    /// Applied mitigation strategy.
    pub strategy: MitigationStrategy,
    /// Bounded worst-case interference delay contributed per frame, in nanoseconds.
    pub worst_case_delay_ns: u64,
    /// Whether this mitigation has been verified against platform evidence.
    pub verified: bool,
}

const EMPTY_CHANNEL: InterferenceChannel = InterferenceChannel {
    resource: SharedResourceKind::L3Cache,
    contenders: CoreMask(0),
    strategy: MitigationStrategy::Disabled,
    worst_case_delay_ns: 0,
    verified: false,
};

/// Admission failure reported by [`Amc20193Registry::assess`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmcViolation {
    /// Invalid configuration or empty descriptor slice.
    InvalidConfig,
    /// Fixed-capacity registry limit exceeded.
    CapacityExceeded,
    /// Safety core shares a resource whose mitigation is `Disabled`.
    UnmitigatedSafetyChannel,
    /// Safety core shares a resource whose mitigation is not verified.
    UnverifiedMitigation,
    /// Interference sum overflowed or exceeded `interference_ceiling_ns` / `deadline_ns`.
    WcetInterferenceExceeded,
    /// A safety partition's CLOS mask overlaps another partition's CLOS mask.
    OverlappingSafetyClos,
    /// Underlying `rt::cache_partition::CatPlan` rejected the cache layout.
    CachePlanInvalid,
    /// Underlying `rt::memguard::MemGuardConfig` rejected the DRAM bandwidth budgets.
    BandwidthBudgetExceeded,
}

/// Outcome of an AMC 20-193 compliance assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amc20193Assessment {
    /// Number of active interference channels evaluated.
    pub channels_checked: usize,
    /// Highest cumulative interference delay charged to any safety domain (ns).
    pub max_safety_interference_ns: u64,
    /// Whether cache partitioning was validated against hardware `CatCapabilities`.
    pub cache_plan_verified: bool,
    /// Whether DRAM bandwidth budgets were validated against `MemGuardConfig`.
    pub memguard_verified: bool,
}

/// Fixed-capacity registry of shared-resource interference channels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amc20193Registry {
    channels: [InterferenceChannel; MAX_INTERFERENCE_CHANNELS],
    len: usize,
}

impl Amc20193Registry {
    /// Creates an empty registry.
    pub const fn new() -> Self {
        Self {
            channels: [EMPTY_CHANNEL; MAX_INTERFERENCE_CHANNELS],
            len: 0,
        }
    }

    /// Registers one interference channel.
    pub fn register(&mut self, channel: InterferenceChannel) -> Result<(), AmcViolation> {
        if channel.contenders.is_empty() {
            return Err(AmcViolation::InvalidConfig);
        }
        if self.len >= MAX_INTERFERENCE_CHANNELS {
            return Err(AmcViolation::CapacityExceeded);
        }
        self.channels[self.len] = channel;
        self.len += 1;
        Ok(())
    }

    /// Returns the number of registered channels.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no channels are registered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Evaluates AMC 20-193 compliance across `domains`, optional CAT plan, and
    /// optional MemGuard DRAM bandwidth configuration.
    pub fn assess(
        &self,
        domains: &[PartitionDomainDescriptor],
        cat: Option<(CatCapabilities, &[CatRequest])>,
        memguard: Option<(u64, u64, &[CoreBudget])>,
    ) -> Result<Amc20193Assessment, AmcViolation> {
        if domains.is_empty() {
            return Err(AmcViolation::InvalidConfig);
        }

        let cache_plan_verified = if let Some((caps, reqs)) = cat {
            CatPlan::new(caps, reqs).map_err(|_| AmcViolation::CachePlanInvalid)?;
            // Independently verify safety CLOS masks are pairwise disjoint from every other request.
            for (i, a) in reqs.iter().enumerate() {
                let fa = a.ways.footprint();
                for b in &reqs[i + 1..] {
                    let fb = b.ways.footprint();
                    if (a.criticality == Criticality::Safety
                        || b.criticality == Criticality::Safety)
                        && (fa & fb) != 0
                    {
                        return Err(AmcViolation::OverlappingSafetyClos);
                    }
                }
            }
            true
        } else {
            false
        };

        let memguard_verified = if let Some((period_ns, guaranteed, budgets)) = memguard {
            MemGuardConfig::new(period_ns, guaranteed, budgets)
                .map_err(|_| AmcViolation::BandwidthBudgetExceeded)?;
            true
        } else {
            false
        };

        let mut max_safety_interference_ns = 0u64;
        if self.len > MAX_INTERFERENCE_CHANNELS {
            return Err(AmcViolation::CapacityExceeded);
        }

        for domain in domains {
            if domain.criticality != Criticality::Safety {
                continue;
            }
            let mut total_interference = 0u64;
            for ch in &self.channels[..self.len] {
                if !ch.contenders.intersects(domain.cores) {
                    continue;
                }
                // Shared contention happens when another core also touches the channel.
                let shared_with_other = (ch.contenders.0 & !domain.cores.0) != 0;
                if shared_with_other {
                    if ch.strategy == MitigationStrategy::Disabled {
                        return Err(AmcViolation::UnmitigatedSafetyChannel);
                    }
                    if !ch.verified {
                        return Err(AmcViolation::UnverifiedMitigation);
                    }
                }
                total_interference = total_interference
                    .checked_add(ch.worst_case_delay_ns)
                    .ok_or(AmcViolation::WcetInterferenceExceeded)?;
            }

            if total_interference > domain.interference_ceiling_ns {
                return Err(AmcViolation::WcetInterferenceExceeded);
            }
            let total_wcet = domain
                .wcet_ns
                .checked_add(total_interference)
                .ok_or(AmcViolation::WcetInterferenceExceeded)?;
            if total_wcet > domain.deadline_ns {
                return Err(AmcViolation::WcetInterferenceExceeded);
            }
            if total_interference > max_safety_interference_ns {
                max_safety_interference_ns = total_interference;
            }
        }

        Ok(Amc20193Assessment {
            channels_checked: self.len,
            max_safety_interference_ns,
            cache_plan_verified,
            memguard_verified,
        })
    }

    /// Checks whether a safety partition's raw CLOS bitmask overlaps any peer entry.
    pub const fn check_clos_disjoint(
        safety_mask: u32,
        peer_masks: &[(PartitionId, Criticality, u32)],
    ) -> Result<(), AmcViolation> {
        if safety_mask == 0 || peer_masks.len() > MAX_CLOS_ENTRIES {
            return Err(AmcViolation::InvalidConfig);
        }
        let mut i = 0;
        while i < peer_masks.len() {
            let (_, _, mask) = peer_masks[i];
            if (safety_mask & mask) != 0 {
                return Err(AmcViolation::OverlappingSafetyClos);
            }
            i += 1;
        }
        Ok(())
    }
}

impl Default for Amc20193Registry {
    fn default() -> Self {
        Self::new()
    }
}

/// Runtime interference escalation state (strictly monotonic).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterferenceState {
    /// Interference remains within certified bounds.
    Nominal = 0,
    /// Best-effort cores have been throttled to protect safety budgets.
    Throttled = 1,
    /// Unrecoverable or unmitigated violation; permanently latched fail-closed.
    FaultLatched = 2,
}

impl InterferenceState {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Nominal,
            1 => Self::Throttled,
            _ => Self::FaultLatched,
        }
    }
}

/// Lock-free monotonic interference escalation latch (`Nominal -> Throttled -> FaultLatched`).
pub struct AtomicInterferenceLatch {
    state: AtomicU8,
}

impl AtomicInterferenceLatch {
    /// Creates a latch in [`InterferenceState::Nominal`].
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(InterferenceState::Nominal as u8),
        }
    }

    /// Reads the current latch state.
    pub fn state(&self) -> InterferenceState {
        InterferenceState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Escalates at least to [`InterferenceState::Throttled`], never lowering the rank.
    pub fn escalate_throttled(&self) -> InterferenceState {
        InterferenceState::from_u8(
            self.state
                .fetch_max(InterferenceState::Throttled as u8, Ordering::AcqRel)
                .max(InterferenceState::Throttled as u8),
        )
    }

    /// Permanently latches [`InterferenceState::FaultLatched`].
    pub fn latch_fault(&self) -> InterferenceState {
        InterferenceState::from_u8(
            self.state
                .fetch_max(InterferenceState::FaultLatched as u8, Ordering::AcqRel)
                .max(InterferenceState::FaultLatched as u8),
        )
    }

    /// Returns `true` when permanently fault-latched.
    pub fn is_fault_latched(&self) -> bool {
        self.state() == InterferenceState::FaultLatched
    }
}

impl Default for AtomicInterferenceLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::tump::PartitionArch;
    use rt::cache_partition::WayMask;

    fn safety_domain(
        id: u16,
        cores: u32,
        wcet: u64,
        deadline: u64,
        ceil: u64,
    ) -> PartitionDomainDescriptor {
        PartitionDomainDescriptor {
            partition: PartitionId(id),
            arch: PartitionArch::Amp,
            criticality: Criticality::Safety,
            cores: CoreMask(cores),
            clos_id: id,
            bandwidth_budget: 200,
            wcet_ns: wcet,
            deadline_ns: deadline,
            interference_ceiling_ns: ceil,
        }
    }

    #[test]
    fn assessment_accepts_verified_mitigations_with_cat_and_memguard() {
        let mut reg = Amc20193Registry::new();
        reg.register(InterferenceChannel {
            resource: SharedResourceKind::L3Cache,
            contenders: CoreMask(0b0011),
            strategy: MitigationStrategy::HardwarePartitioned,
            worst_case_delay_ns: 20_000,
            verified: true,
        })
        .unwrap();
        reg.register(InterferenceChannel {
            resource: SharedResourceKind::DramBus,
            contenders: CoreMask(0b0011),
            strategy: MitigationStrategy::BandwidthRegulated,
            worst_case_delay_ns: 30_000,
            verified: true,
        })
        .unwrap();

        let domains = [safety_domain(1, 0b0001, 400_000, 500_000, 100_000)];
        let caps = CatCapabilities {
            cbm_len: 8,
            num_clos: 4,
            contiguous_cbm: true,
            cdp: false,
        };
        let cat_reqs = [
            CatRequest {
                partition: PartitionId(1),
                criticality: Criticality::Safety,
                ways: WayMask::Unified(0b0000_0011),
            },
            CatRequest {
                partition: PartitionId(2),
                criticality: Criticality::BestEffort,
                ways: WayMask::Unified(0b1111_1100),
            },
        ];
        let budgets = [
            CoreBudget {
                budget: 200,
                regulated: false,
            },
            CoreBudget {
                budget: 300,
                regulated: true,
            },
        ];
        let ok = reg
            .assess(
                &domains,
                Some((caps, &cat_reqs)),
                Some((1_000_000, 600, &budgets)),
            )
            .unwrap();
        assert_eq!(ok.channels_checked, 2);
        assert_eq!(ok.max_safety_interference_ns, 50_000);
        assert!(ok.cache_plan_verified);
        assert!(ok.memguard_verified);
    }

    #[test]
    fn assessment_rejects_disabled_unverified_and_overflow() {
        let domains = [safety_domain(1, 0b0001, 400_000, 450_000, 60_000)];

        let mut reg_unmit = Amc20193Registry::new();
        reg_unmit
            .register(InterferenceChannel {
                resource: SharedResourceKind::DramBus,
                contenders: CoreMask(0b0011),
                strategy: MitigationStrategy::Disabled,
                worst_case_delay_ns: 1_000,
                verified: false,
            })
            .unwrap();
        assert_eq!(
            reg_unmit.assess(&domains, None, None),
            Err(AmcViolation::UnmitigatedSafetyChannel)
        );

        let mut reg_unver = Amc20193Registry::new();
        reg_unver
            .register(InterferenceChannel {
                resource: SharedResourceKind::Interconnect,
                contenders: CoreMask(0b0011),
                strategy: MitigationStrategy::TimeMultiplexed,
                worst_case_delay_ns: 1_000,
                verified: false,
            })
            .unwrap();
        assert_eq!(
            reg_unver.assess(&domains, None, None),
            Err(AmcViolation::UnverifiedMitigation)
        );

        let mut reg_over = Amc20193Registry::new();
        reg_over
            .register(InterferenceChannel {
                resource: SharedResourceKind::MemoryController,
                contenders: CoreMask(0b0011),
                strategy: MitigationStrategy::BandwidthRegulated,
                worst_case_delay_ns: 55_000,
                verified: true,
            })
            .unwrap();
        assert_eq!(
            reg_over.assess(&domains, None, None),
            Err(AmcViolation::WcetInterferenceExceeded)
        );
    }

    #[test]
    fn interference_latch_is_monotonic() {
        let latch = AtomicInterferenceLatch::new();
        assert_eq!(latch.state(), InterferenceState::Nominal);
        assert_eq!(latch.escalate_throttled(), InterferenceState::Throttled);
        assert_eq!(latch.latch_fault(), InterferenceState::FaultLatched);
        assert!(latch.is_fault_latched());
        assert_eq!(latch.escalate_throttled(), InterferenceState::FaultLatched);
    }
}
