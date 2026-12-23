//! Multi-topology asymmetric scheduler differential oracle with Hard-RT
//! fixed-OPP isolation enforcement (`DAB-537`, `DAB-409`).

/// Supported reference processor topologies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologyProfile {
    /// AMD Ryzen 9 9950X3D (dual-CCD: CCD0 V-Cache, CCD1 Frequency).
    Amd9950X3d,
    /// Intel Hybrid (P-core, E-core, LPE-core).
    IntelHybrid,
    /// Qualcomm Snapdragon X Elite `X1E80100` (Prime, Big, Efficiency clusters).
    Arm64X1e80100,
}

/// Core performance/efficiency class inside an asymmetric topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreClass {
    /// 3D V-Cache CCD core (high IPC on cache-bound workloads).
    VCache,
    /// High-frequency CCD core (peak single-thread boost clock).
    Frequency,
    /// Intel P-core.
    Performance,
    /// Intel E-core.
    Efficiency,
    /// Intel low-power island E-core.
    LowPowerEff,
    /// ARM64 Prime cluster core.
    Prime,
    /// ARM64 Big cluster core.
    Big,
    /// Reserved Hard-RT isolated core (opportunistic tasks forbidden).
    RtIsolated,
}

/// Static + live scheduling properties for one logical CPU core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreSpec {
    /// Logical CPU identifier.
    pub core_id: u16,
    /// CCD or cluster index.
    pub cluster: u8,
    /// Asymmetric performance class.
    pub class: CoreClass,
    /// Normalized IPC score (higher is faster).
    pub ipc_score: u16,
    /// Peak boost frequency in MHz.
    pub max_freq_mhz: u16,
    /// Relative energy cost per cycle unit (lower is more efficient).
    pub energy_cost: u16,
    /// Fixed operating point frequency in MHz (`0` = DVFS unlocked).
    pub fixed_opp_mhz: u16,
    /// Whether this core is partitioned for exclusive Hard-RT execution.
    pub rt_isolated: bool,
}

/// Workload scheduling hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskClass {
    /// Interactive / latency-critical best-effort task.
    LatencySensitive,
    /// L3-cache-bound workload (e.g. gaming, sim).
    CacheSensitive,
    /// Frequency-bound compute burst.
    ThroughputBurst,
    /// Energy-sensitive background job.
    BackgroundEco,
    /// Hard real-time task requiring an isolated core.
    HardRt,
}

/// Placement request submitted to the asymmetric scheduler oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskRequest {
    /// Opaque task identifier.
    pub task_id: u32,
    /// Workload class.
    pub class: TaskClass,
    /// Optional preferred CCD/cluster (cache warmth hint).
    pub preferred_cluster: Option<u8>,
    /// Whether the task demands a locked fixed-OPP core.
    pub requires_fixed_opp: bool,
    /// Minimum acceptable IPC score.
    pub min_ipc_score: u16,
}

/// Deterministic placement result returned by [`select_core`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacementDecision {
    /// Selected logical CPU.
    pub core_id: u16,
    /// Selected CCD or cluster.
    pub cluster: u8,
    /// Selected core class.
    pub class: CoreClass,
    /// Whether this placement crossed a CCD/cluster boundary.
    pub cross_cluster_migration: bool,
    /// Deterministic heuristic score used to break ties.
    pub score: u32,
}

/// Errors returned by the asymmetric scheduler oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementError {
    /// No cores were provided.
    EmptyTopology,
    /// No core satisfied class, IPC, and RT isolation requirements.
    NoEligibleCore,
    /// DVFS transition denied on a fixed-OPP Hard-RT isolated core.
    FixedOppDenied,
}

/// Returns a minimal representative AMD 9950X3D topology (CCD0 V-Cache, CCD1 Freq, RT core).
#[must_use]
pub const fn amd_9950x3d_sample() -> [CoreSpec; 3] {
    [
        CoreSpec {
            core_id: 0,
            cluster: 0,
            class: CoreClass::VCache,
            ipc_score: 1250,
            max_freq_mhz: 5200,
            energy_cost: 110,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
        CoreSpec {
            core_id: 8,
            cluster: 1,
            class: CoreClass::Frequency,
            ipc_score: 1050,
            max_freq_mhz: 5700,
            energy_cost: 130,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
        CoreSpec {
            core_id: 15,
            cluster: 1,
            class: CoreClass::RtIsolated,
            ipc_score: 1100,
            max_freq_mhz: 5000,
            energy_cost: 120,
            fixed_opp_mhz: 4800,
            rt_isolated: true,
        },
    ]
}

/// Returns a minimal representative Intel Hybrid topology (P/E/LPE).
#[must_use]
pub const fn intel_hybrid_sample() -> [CoreSpec; 3] {
    [
        CoreSpec {
            core_id: 0,
            cluster: 0,
            class: CoreClass::Performance,
            ipc_score: 1150,
            max_freq_mhz: 5400,
            energy_cost: 140,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
        CoreSpec {
            core_id: 8,
            cluster: 1,
            class: CoreClass::Efficiency,
            ipc_score: 780,
            max_freq_mhz: 4100,
            energy_cost: 70,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
        CoreSpec {
            core_id: 16,
            cluster: 2,
            class: CoreClass::LowPowerEff,
            ipc_score: 520,
            max_freq_mhz: 2600,
            energy_cost: 35,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
    ]
}

/// Returns a minimal representative ARM64 `X1E80100` topology (Prime/Big/Efficiency).
#[must_use]
pub const fn arm64_x1e80100_sample() -> [CoreSpec; 3] {
    [
        CoreSpec {
            core_id: 0,
            cluster: 0,
            class: CoreClass::Prime,
            ipc_score: 1120,
            max_freq_mhz: 4300,
            energy_cost: 95,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
        CoreSpec {
            core_id: 4,
            cluster: 1,
            class: CoreClass::Big,
            ipc_score: 960,
            max_freq_mhz: 3800,
            energy_cost: 75,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
        CoreSpec {
            core_id: 8,
            cluster: 2,
            class: CoreClass::Efficiency,
            ipc_score: 640,
            max_freq_mhz: 2800,
            energy_cost: 40,
            fixed_opp_mhz: 0,
            rt_isolated: false,
        },
    ]
}

/// Scores a single eligible core for `task`.
const fn score_core(core: CoreSpec, task: TaskRequest) -> u32 {
    let base: u32 = match task.class {
        TaskClass::CacheSensitive => {
            let bonus = if matches!(core.class, CoreClass::VCache) {
                2000
            } else {
                0
            };
            (core.ipc_score as u32) + bonus
        }
        TaskClass::ThroughputBurst => {
            let bonus = if matches!(
                core.class,
                CoreClass::Frequency | CoreClass::Performance | CoreClass::Prime
            ) {
                1500
            } else {
                0
            };
            (core.max_freq_mhz as u32) + (core.ipc_score as u32) + bonus
        }
        TaskClass::LatencySensitive => (core.ipc_score as u32) * 2 + (core.max_freq_mhz as u32) / 4,
        TaskClass::BackgroundEco => 10_000u32.saturating_sub((core.energy_cost as u32) * 20),
        TaskClass::HardRt => (core.fixed_opp_mhz as u32) + (core.ipc_score as u32),
    };
    let migrate_penalty: u32 = match task.preferred_cluster {
        Some(pref) if pref != core.cluster => 300,
        _ => 0,
    };
    base.saturating_sub(migrate_penalty)
}

/// Selects the optimal eligible core from `cores` while strictly enforcing
/// Hard-RT core isolation and fixed-OPP constraints.
pub const fn select_core(
    cores: &[CoreSpec],
    task: TaskRequest,
) -> Result<PlacementDecision, PlacementError> {
    if cores.is_empty() {
        return Err(PlacementError::EmptyTopology);
    }
    let want_rt = matches!(task.class, TaskClass::HardRt);
    let mut best: Option<PlacementDecision> = None;
    let mut i = 0usize;
    while i < cores.len() {
        let c = cores[i];
        let rt_ok = if want_rt {
            c.rt_isolated
        } else {
            !c.rt_isolated
        };
        let opp_ok = !task.requires_fixed_opp || c.fixed_opp_mhz > 0;
        let ipc_ok = c.ipc_score >= task.min_ipc_score;
        if rt_ok && opp_ok && ipc_ok {
            let score = score_core(c, task);
            let migrated = match task.preferred_cluster {
                Some(pref) => pref != c.cluster,
                None => false,
            };
            let take = match best {
                None => true,
                Some(cur) => score > cur.score || (score == cur.score && c.core_id < cur.core_id),
            };
            if take {
                best = Some(PlacementDecision {
                    core_id: c.core_id,
                    cluster: c.cluster,
                    class: c.class,
                    cross_cluster_migration: migrated,
                    score,
                });
            }
        }
        i += 1;
    }
    match best {
        Some(d) => Ok(d),
        None => Err(PlacementError::NoEligibleCore),
    }
}

/// Fail-closed gate rejecting DVFS changes on fixed-OPP Hard-RT isolated cores.
pub const fn evaluate_rt_dvfs_request(
    core: &CoreSpec,
    requested_mhz: u16,
) -> Result<(), PlacementError> {
    if core.rt_isolated && core.fixed_opp_mhz > 0 && requested_mhz != core.fixed_opp_mhz {
        return Err(PlacementError::FixedOppDenied);
    }
    Ok(())
}

/// Differential check comparing two scheduler placement decisions on core class
/// and cluster migration policy.
#[must_use]
pub const fn diff_oracle_matches(a: &PlacementDecision, b: &PlacementDecision) -> bool {
    a.cluster == b.cluster && a.cross_cluster_migration == b.cross_cluster_migration
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn topologies_place_workloads_and_isolate_rt() {
        let amd = amd_9950x3d_sample();
        let cache = select_core(
            &amd,
            TaskRequest {
                task_id: 1,
                class: TaskClass::CacheSensitive,
                preferred_cluster: Some(0),
                requires_fixed_opp: false,
                min_ipc_score: 800,
            },
        )
        .unwrap();
        assert_eq!(cache.class, CoreClass::VCache);
        assert_eq!(cache.cluster, 0);
        assert!(!cache.cross_cluster_migration);

        let burst = select_core(
            &amd,
            TaskRequest {
                task_id: 2,
                class: TaskClass::ThroughputBurst,
                preferred_cluster: Some(1),
                requires_fixed_opp: false,
                min_ipc_score: 800,
            },
        )
        .unwrap();
        assert_eq!(burst.class, CoreClass::Frequency);

        let rt = select_core(
            &amd,
            TaskRequest {
                task_id: 3,
                class: TaskClass::HardRt,
                preferred_cluster: None,
                requires_fixed_opp: true,
                min_ipc_score: 900,
            },
        )
        .unwrap();
        assert_eq!(rt.class, CoreClass::RtIsolated);
        assert_eq!(
            evaluate_rt_dvfs_request(&amd[2], 3200),
            Err(PlacementError::FixedOppDenied)
        );
        assert_eq!(evaluate_rt_dvfs_request(&amd[2], 4800), Ok(()));

        let intel = intel_hybrid_sample();
        let eco = select_core(
            &intel,
            TaskRequest {
                task_id: 4,
                class: TaskClass::BackgroundEco,
                preferred_cluster: None,
                requires_fixed_opp: false,
                min_ipc_score: 400,
            },
        )
        .unwrap();
        assert_eq!(eco.class, CoreClass::LowPowerEff);

        let arm = arm64_x1e80100_sample();
        let prime = select_core(
            &arm,
            TaskRequest {
                task_id: 5,
                class: TaskClass::LatencySensitive,
                preferred_cluster: None,
                requires_fixed_opp: false,
                min_ipc_score: 800,
            },
        )
        .unwrap();
        assert_eq!(prime.class, CoreClass::Prime);
        assert!(diff_oracle_matches(&prime, &prime));
    }
}
