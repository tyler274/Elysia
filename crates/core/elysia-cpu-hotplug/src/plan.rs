//! Ordered CPU online/offline execution plans, migration target selection,
//! and rollback-safe orchestration over hardware-independent ops.

use crate::{
    registry::CpuHotplugRegistry,
    state::{CpuArch, HotplugError, HotplugStep, MAX_HOTPLUG_CPUS, cpu_bit},
};

/// Ordered quiesce checklist describing the exact architectural steps required
/// to offline a CPU cleanly on a given ISA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuiesceChecklist {
    /// Target architecture.
    pub arch: CpuArch,
    /// Logical CPU ID being offlined.
    pub victim: usize,
    /// Hardware ID (APIC/x2APIC ID or masked MPIDR).
    pub hw_id: u64,
    /// Selected destination CPU for IRQ and runqueue migration.
    pub target: usize,
    /// Ordered sequence of protocol phases.
    pub steps: [HotplugStep; 5],
}

/// Builds the canonical 5-phase offline quiesce checklist for `victim -> target`.
pub const fn build_quiesce_checklist(
    arch: CpuArch,
    victim: usize,
    hw_id: u64,
    target: usize,
) -> QuiesceChecklist {
    QuiesceChecklist {
        arch,
        victim,
        hw_id,
        target,
        steps: [
            HotplugStep::MarkDraining,
            HotplugStep::QuiesceIrqs,
            HotplugStep::MigrateRunqueue,
            HotplugStep::TeardownPerCpu,
            HotplugStep::PowerOff,
        ],
    }
}

/// Outcome summary of a completed CPU offline transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineReport {
    /// Logical CPU ID taken offline.
    pub victim: usize,
    /// Destination CPU that received migrated IRQs and tasks.
    pub target: usize,
    /// Number of IRQs / SPIs migrated away from `victim`.
    pub irqs_migrated: usize,
    /// Number of runnable/throttled tasks migrated away from `victim`.
    pub tasks_migrated: usize,
}

/// Hardware/kernel callbacks invoked in strict lifecycle order by
/// [`bring_cpu_online`] and [`take_cpu_offline`].
pub trait CpuHotplugOps {
    /// Powers on the secondary CPU (`INIT-SIPI-SIPI` on `x86_64`, PSCI `CPU_ON` on `aarch64`).
    fn power_on_cpu(&mut self, cpu: usize, hw_id: u64) -> Result<(), HotplugError>;
    /// Initializes per-CPU tables, stack, and allocator TLS slots.
    fn init_percpu(&mut self, cpu: usize) -> Result<(), HotplugError>;
    /// Enables local timer and interrupt delivery (APIC / GICv3 redistributor).
    fn enable_irqs(&mut self, cpu: usize) -> Result<(), HotplugError>;
    /// Attaches the CPU's runqueue to the global scheduler.
    fn attach_scheduler(&mut self, cpu: usize) -> Result<(), HotplugError>;
    /// Masks local IRQs and migrates SPI/MSI affinity from `victim` to `target`.
    fn quiesce_and_migrate_irqs(
        &mut self,
        victim: usize,
        target: usize,
    ) -> Result<usize, HotplugError>;
    /// Drains runnable and throttled tasks from `victim` to `target`.
    fn drain_runqueue(&mut self, victim: usize, target: usize) -> Result<usize, HotplugError>;
    /// Tears down per-CPU timer, allocator TLS, and scratch state.
    fn teardown_percpu(&mut self, victim: usize) -> Result<(), HotplugError>;
    /// Parks the `x86_64` AP (`cli; hlt`) or calls `aarch64` PSCI `CPU_OFF`.
    fn power_off_cpu(&mut self, victim: usize) -> Result<(), HotplugError>;
}

/// Selects a deterministic, eligible migration target CPU (`!= victim`) from
/// the active routing mask (`online_mask & !draining_mask`).
///
/// Honors `preferred` if it is in range, differs from `victim`, and is active;
/// otherwise selects the lowest-numbered eligible CPU.
#[inline]
pub const fn pick_migration_target(
    online_mask: u64,
    draining_mask: u64,
    victim: usize,
    preferred: Option<usize>,
) -> Option<usize> {
    if victim >= MAX_HOTPLUG_CPUS {
        return None;
    }
    let victim_bit = 1u64 << victim;
    let eligible = online_mask & !draining_mask & !victim_bit;
    if eligible == 0 {
        return None;
    }
    if let Some(pref) = preferred
        && pref < MAX_HOTPLUG_CPUS
        && pref != victim
        && (eligible & (1u64 << pref)) != 0
    {
        return Some(pref);
    }
    Some(eligible.trailing_zeros() as usize)
}

/// Brings a present-offline CPU online in strict order:
/// `PowerOn -> PerCpuInit -> IrqEnable -> SchedAttach -> PublishOnline`.
///
/// On any failure before `PublishOnline`, attempts best-effort `power_off_cpu`
/// and never marks the CPU online in `registry`.
pub fn bring_cpu_online(
    registry: &CpuHotplugRegistry,
    cpu: usize,
    hw_id: u64,
    ops: &mut impl CpuHotplugOps,
) -> Result<(), HotplugError> {
    registry.try_begin_online(cpu)?;
    ops.power_on_cpu(cpu, hw_id)?;
    if let Err(err) = ops.init_percpu(cpu) {
        let _ = ops.power_off_cpu(cpu);
        return Err(err);
    }
    if let Err(err) = ops.enable_irqs(cpu) {
        let _ = ops.teardown_percpu(cpu);
        let _ = ops.power_off_cpu(cpu);
        return Err(err);
    }
    if let Err(err) = ops.attach_scheduler(cpu) {
        let _ = ops.teardown_percpu(cpu);
        let _ = ops.power_off_cpu(cpu);
        return Err(err);
    }
    registry.finish_online(cpu)
}

/// Takes an online non-boot CPU offline in strict order:
/// `MarkDraining -> QuiesceIrqs -> MigrateRunqueue -> TeardownPerCpu -> PowerOff`.
///
/// If `quiesce_and_migrate_irqs` or `drain_runqueue` fails, safely rolls back
/// `Draining -> Online` so the CPU remains usable and no tasks are orphaned.
pub fn take_cpu_offline(
    registry: &CpuHotplugRegistry,
    victim: usize,
    preferred_target: Option<usize>,
    ops: &mut impl CpuHotplugOps,
) -> Result<OfflineReport, HotplugError> {
    let _victim_bit = cpu_bit(victim).ok_or(HotplugError::InvalidCpuId)?;
    registry.try_begin_offline(victim)?;

    let target = match pick_migration_target(
        registry.online_mask(),
        registry.draining_mask(),
        victim,
        preferred_target,
    ) {
        Some(t) => t,
        None => {
            let _ = registry.abort_offline(victim);
            return Err(HotplugError::NoMigrationTarget);
        }
    };

    let irqs_migrated = match ops.quiesce_and_migrate_irqs(victim, target) {
        Ok(n) => n,
        Err(err) => {
            let _ = registry.abort_offline(victim);
            return Err(err);
        }
    };

    let tasks_migrated = match ops.drain_runqueue(victim, target) {
        Ok(n) => n,
        Err(err) => {
            let _ = registry.abort_offline(victim);
            return Err(err);
        }
    };

    // Past drain: keep draining flag set rather than silently re-exposing torn state.
    ops.teardown_percpu(victim)?;
    ops.power_off_cpu(victim)?;

    registry.finish_offline(victim)?;

    Ok(OfflineReport {
        victim,
        target,
        irqs_migrated,
        tasks_migrated,
    })
}
