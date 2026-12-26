//! Kernel integration layer for pure-safe [`elysia_cpu_hotplug`] dynamic CPU
//! hot-add and hot-remove orchestration.

#[allow(unused_imports)]
pub use elysia_cpu_hotplug::{
    BOOT_CPU_ID, CpuArch, CpuHotplugOps, CpuHotplugRegistry, CpuState, CpuTopologyEntry,
    FirmwareCpuKind, HotplugError, HotplugStep, OfflineReport, QuiesceChecklist, bring_cpu_online,
    build_quiesce_checklist, classify_fdt_cpu_status, classify_madt_cpu_flags, classify_madt_lapic,
    mask_mpidr_affinity, pick_migration_target, take_cpu_offline,
};

/// Global hotplug registry initialized with BSP CPU `0` present and online.
static CPU_HOTPLUG: CpuHotplugRegistry = CpuHotplugRegistry::new_with_boot_cpu();

/// Returns a reference to the global CPU hotplug registry.
#[allow(dead_code)]
#[inline]
pub fn registry() -> &'static CpuHotplugRegistry {
    &CPU_HOTPLUG
}

/// Registers a firmware-discovered CPU (ACPI MADT or FDT) as present.
pub fn register_present_cpu(cpu_id: usize) -> Result<(), HotplugError> {
    CPU_HOTPLUG.register_present(cpu_id)
}

/// Marks a secondary CPU as present and online once its arch/IRQ/sched init completes.
pub fn mark_cpu_online(cpu_id: usize) -> Result<(), HotplugError> {
    let _ = CPU_HOTPLUG.register_present(cpu_id);
    match CPU_HOTPLUG.finish_online(cpu_id) {
        Ok(()) | Err(HotplugError::AlreadyOnline) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Marks a draining CPU as fully offline after teardown and power-off complete.
#[allow(dead_code)]
pub fn mark_cpu_offline(cpu_id: usize) -> Result<(), HotplugError> {
    CPU_HOTPLUG.finish_offline(cpu_id)
}

/// Returns the bitmask of CPUs currently online.
#[allow(dead_code)]
#[inline]
pub fn online_mask() -> u64 {
    CPU_HOTPLUG.online_mask()
}

/// Returns the bitmask of CPUs eligible for new IRQ and scheduler placement.
#[allow(dead_code)]
#[inline]
pub fn active_routing_mask() -> u64 {
    CPU_HOTPLUG.active_routing_mask()
}

/// Returns `true` iff `cpu_id` is online and not currently draining.
#[allow(dead_code)]
#[inline]
pub fn is_cpu_online(cpu_id: usize) -> bool {
    CPU_HOTPLUG.is_active_for_routing(cpu_id)
}

/// Selects a valid migration target CPU (`!= victim`) for IRQ and runqueue drain.
#[allow(dead_code)]
#[inline]
pub fn select_migration_target(victim: usize, preferred: Option<usize>) -> Option<usize> {
    pick_migration_target(
        CPU_HOTPLUG.online_mask(),
        CPU_HOTPLUG.draining_mask(),
        victim,
        preferred,
    )
}

/// Executes an ordered CPU online sequence against the global registry.
#[allow(dead_code)]
pub fn online_cpu_with_ops(
    cpu_id: usize,
    hw_id: u64,
    ops: &mut impl CpuHotplugOps,
) -> Result<(), HotplugError> {
    bring_cpu_online(&CPU_HOTPLUG, cpu_id, hw_id, ops)
}

/// Executes an ordered CPU offline sequence against the global registry.
#[allow(dead_code)]
pub fn offline_cpu_with_ops(
    victim: usize,
    preferred: Option<usize>,
    ops: &mut impl CpuHotplugOps,
) -> Result<OfflineReport, HotplugError> {
    take_cpu_offline(&CPU_HOTPLUG, victim, preferred, ops)
}
