//! Dynamic CPU hot-add and hot-remove state definitions, ACPI MADT / FDT
//! topology classification, and transition invariants.

/// Maximum number of logical CPUs tracked by bitmask-backed hotplug tables.
///
/// Matches `crates/kernel/src/arch/x86_64/percpu.rs::MAX_CPUS`.
pub const MAX_HOTPLUG_CPUS: usize = 64;

/// Protected bootstrap processor logical ID (never eligible for offlining).
pub const BOOT_CPU_ID: usize = 0;

/// ACPI 6.5 MADT Local APIC / x2APIC flag: processor is enabled at boot.
pub const MADT_CPU_ENABLED: u32 = 1 << 0;

/// ACPI 6.5 MADT Local APIC / x2APIC flag: processor may be enabled at runtime.
pub const MADT_CPU_ONLINE_CAPABLE: u32 = 1 << 1;

/// Sentinel APIC ID in ACPI 6.5 MADT Type 0 indicating a Type 9 x2APIC entry.
pub const MADT_LAPIC_X2APIC_SENTINEL: u8 = 0xFF;

/// ARMv8 `MPIDR_EL1` affinity bits mask (`Aff3[39:32] | Aff2[23:16] | Aff1[15:8] | Aff0[7:0]`).
pub const MPIDR_AFFINITY_MASK: u64 = 0x00FF_00FF_FFFF;

/// Target architecture identifying the hardware bring-up and quiesce protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuArch {
    /// `x86_64` Local APIC / x2APIC (`INIT-SIPI-SIPI` + AP park).
    X86_64Apic,
    /// `aarch64` PSCI `CPU_ON` / `CPU_OFF` with GICv3 redistributor sleep and SPI migration.
    Arm64Mpidr,
}

/// Lifecycle state of a logical CPU slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuState {
    /// Not described by firmware topology (ACPI MADT or FDT).
    Absent,
    /// Present in firmware topology and online-capable, currently powered off.
    PresentOffline,
    /// Power-on / trampoline / per-CPU initialization in progress.
    Starting,
    /// Fully online, servicing interrupts and scheduler tasks.
    Online,
    /// Offlining started; excluded from new task/IRQ routing while draining.
    Draining,
    /// IRQs masked/migrated and runqueue drained; ready for per-CPU teardown.
    Quiesced,
    /// Per-CPU state torn down and hardware parked / powered off cleanly.
    Parked,
    /// Hardware bring-up or power-off failed; quarantined from automatic online.
    Faulted,
}

/// Classification of a firmware-described CPU entry (MADT or FDT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareCpuKind {
    /// CPU is neither enabled nor online-capable (ignore).
    Unusable,
    /// CPU is enabled for immediate boot bring-up.
    BootEnabled,
    /// CPU is disabled at boot but marked online-capable for runtime hot-add.
    HotAddCandidate,
}

/// Topology metadata for a single firmware-described logical CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTopologyEntry {
    /// Dense logical CPU identifier in `0..MAX_HOTPLUG_CPUS`.
    pub logical_id: u8,
    /// Hardware identifier (APIC/x2APIC ID on `x86_64`, masked MPIDR on `aarch64`).
    pub hw_id: u64,
    /// Architecture protocol family.
    pub arch: CpuArch,
    /// Firmware classification derived from MADT flags or FDT `status`.
    pub kind: FirmwareCpuKind,
    /// Proximity / NUMA domain identifier.
    pub numa_domain: u32,
}

/// Ordered phases of CPU online bring-up and offline tear-down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotplugStep {
    /// Firmware / INIT-SIPI-SIPI / PSCI `CPU_ON` entry.
    PowerOn,
    /// Per-CPU GDT/TSS/GSBASE/TPIDR/heap TLS initialization.
    PerCpuInit,
    /// Local interrupt controller (APIC / GICv3 redistributor) enablement.
    IrqEnable,
    /// Scheduler runqueue initialization and online eligibility.
    SchedAttach,
    /// Atomic publication of the online bit.
    PublishOnline,
    /// Atomic exclusion from new IRQ and scheduler placement.
    MarkDraining,
    /// IRQ masking and SPI/MSI migration away from victim.
    QuiesceIrqs,
    /// Runqueue task drain and migration to target CPU.
    MigrateRunqueue,
    /// Per-CPU allocator TLS / timer / local state teardown.
    TeardownPerCpu,
    /// Hardware AP park (`cli; hlt`) or PSCI `CPU_OFF`.
    PowerOff,
    /// Safe abort restoring an online CPU after pre-teardown drain failure.
    RollbackOnline,
}

/// Typed error returned by hotplug state machine, registry, and execution APIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotplugError {
    /// Logical CPU ID is outside `0..MAX_HOTPLUG_CPUS`.
    InvalidCpuId,
    /// Requested state transition is illegal from the current state.
    InvalidTransition,
    /// Bootstrap processor (`cpu == 0`) cannot be taken offline.
    BootCpuProtected,
    /// Refused to offline the last remaining online, non-draining CPU.
    LastOnlineCpu,
    /// Target CPU is not currently present in firmware topology.
    NotPresent,
    /// Target CPU is already online.
    AlreadyOnline,
    /// Target CPU is not currently online.
    NotOnline,
    /// Target CPU is currently draining.
    AlreadyDraining,
    /// No eligible migration target CPU exists (online, non-draining, `!= victim`).
    NoMigrationTarget,
    /// Another hotplug transition holds the exclusive writer gate.
    Busy,
    /// Registry mask invariant violated (`online & !present != 0`).
    InvalidMask,
    /// Capacity limit exceeded.
    CapacityExceeded,
    /// Bounded wait timed out during bring-up or redistributor quiesce.
    Timeout,
    /// Firmware call (PSCI / ACPI) returned an error.
    FirmwareError,
    /// Quiesce or runqueue drain failed to vacate the victim CPU.
    QuiesceIncomplete,
    /// Malformed MADT or FDT CPU descriptor.
    TopologyParseError,
}

/// Returns the single-bit mask for `cpu`, or `None` if `cpu >= MAX_HOTPLUG_CPUS`.
#[inline]
pub const fn cpu_bit(cpu: usize) -> Option<u64> {
    if cpu < MAX_HOTPLUG_CPUS {
        Some(1u64 << cpu)
    } else {
        None
    }
}

/// Returns `true` iff transitioning from `from` to `to` is legal.
///
/// Enforces fail-closed lifecycle ordering:
/// - `Absent` may only enter `PresentOffline`.
/// - `PresentOffline` / `Parked` may only enter `Starting`.
/// - `Starting` may enter `Online`, `Parked` (clean rollback), or `Faulted`.
/// - `Online` may only enter `Draining`.
/// - `Draining` may enter `Quiesced` or roll back to `Online`.
/// - `Quiesced` may only enter `Parked` or `Faulted`.
/// - `Faulted` is terminal (must be re-cleared by explicit firmware reset).
#[inline]
pub const fn is_valid_transition(from: CpuState, to: CpuState) -> bool {
    matches!(
        (from, to),
        (CpuState::Absent, CpuState::PresentOffline)
            | (CpuState::PresentOffline, CpuState::Starting)
            | (CpuState::Parked, CpuState::Starting)
            | (CpuState::Starting, CpuState::Online)
            | (CpuState::Starting, CpuState::Parked)
            | (CpuState::Starting, CpuState::Faulted)
            | (CpuState::Online, CpuState::Draining)
            | (CpuState::Draining, CpuState::Quiesced)
            | (CpuState::Draining, CpuState::Online)
            | (CpuState::Quiesced, CpuState::Parked)
            | (CpuState::Quiesced, CpuState::Faulted)
    )
}

/// Classifies ACPI 6.5 MADT `LocalApic` / `LocalX2Apic` processor flags.
#[inline]
pub const fn classify_madt_cpu_flags(flags: u32) -> FirmwareCpuKind {
    if (flags & MADT_CPU_ENABLED) != 0 {
        FirmwareCpuKind::BootEnabled
    } else if (flags & MADT_CPU_ONLINE_CAPABLE) != 0 {
        FirmwareCpuKind::HotAddCandidate
    } else {
        FirmwareCpuKind::Unusable
    }
}

/// Classifies an ACPI 6.5 MADT Type 0 `LocalApic` record, rejecting the
/// `0xFF` sentinel reserved for Type 9 `LocalX2Apic` entries.
#[inline]
pub const fn classify_madt_lapic(apic_id: u8, flags: u32) -> FirmwareCpuKind {
    if apic_id == MADT_LAPIC_X2APIC_SENTINEL {
        FirmwareCpuKind::Unusable
    } else {
        classify_madt_cpu_flags(flags)
    }
}

/// Classifies an FDT CPU node `status` property (`None` defaults to enabled
/// per Devicetree Specification v0.4 section 2.3.4).
#[inline]
pub fn classify_fdt_cpu_status(status: Option<&str>) -> FirmwareCpuKind {
    match status {
        None | Some("okay") | Some("ok") => FirmwareCpuKind::BootEnabled,
        Some("disabled") => FirmwareCpuKind::HotAddCandidate,
        Some(_) => FirmwareCpuKind::Unusable,
    }
}

/// Extracts the architectural affinity fields (`Aff3:Aff2:Aff1:Aff0`) from an
/// ARMv8 `MPIDR_EL1` or FDT `reg` value.
#[inline]
pub const fn mask_mpidr_affinity(mpidr: u64) -> u64 {
    mpidr & MPIDR_AFFINITY_MASK
}

/// Validates whether `victim` may enter `Draining` given the current masks.
#[inline]
pub const fn can_begin_offline(
    present_mask: u64,
    online_mask: u64,
    draining_mask: u64,
    victim: usize,
) -> Result<(), HotplugError> {
    if victim >= MAX_HOTPLUG_CPUS {
        return Err(HotplugError::InvalidCpuId);
    }
    if victim == BOOT_CPU_ID {
        return Err(HotplugError::BootCpuProtected);
    }
    let bit = 1u64 << victim;
    if (online_mask & !present_mask) != 0 {
        return Err(HotplugError::InvalidMask);
    }
    if (online_mask & bit) == 0 {
        return Err(HotplugError::NotOnline);
    }
    if (draining_mask & bit) != 0 {
        return Err(HotplugError::AlreadyDraining);
    }
    let remaining_active = online_mask & !draining_mask & !bit;
    if remaining_active == 0 {
        return Err(HotplugError::LastOnlineCpu);
    }
    Ok(())
}

/// Validates whether `cpu` may begin coming online given the current masks.
#[inline]
pub const fn can_begin_online(
    present_mask: u64,
    online_mask: u64,
    draining_mask: u64,
    cpu: usize,
) -> Result<(), HotplugError> {
    if cpu >= MAX_HOTPLUG_CPUS {
        return Err(HotplugError::InvalidCpuId);
    }
    let bit = 1u64 << cpu;
    if (online_mask & !present_mask) != 0 {
        return Err(HotplugError::InvalidMask);
    }
    if (present_mask & bit) == 0 {
        return Err(HotplugError::NotPresent);
    }
    if (online_mask & bit) != 0 {
        return Err(HotplugError::AlreadyOnline);
    }
    if (draining_mask & bit) != 0 {
        return Err(HotplugError::AlreadyDraining);
    }
    Ok(())
}

/// Returns `true` iff `online_mask` and `draining_mask` preserve core safety
/// invariants (`online <= present`, `draining <= online`, `online != 0`).
#[inline]
pub const fn masks_invariant_ok(present_mask: u64, online_mask: u64, draining_mask: u64) -> bool {
    (online_mask & !present_mask) == 0 && (draining_mask & !online_mask) == 0 && online_mask != 0
}
