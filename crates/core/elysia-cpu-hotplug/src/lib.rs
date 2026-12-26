//! Pure-safe `#![no_std]` dynamic CPU hot-add and hot-remove state machine,
//! topology classification, concurrent registry, and quiesce/rollback planner.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod plan;
pub mod registry;
pub mod state;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use plan::{
    CpuHotplugOps, OfflineReport, QuiesceChecklist, bring_cpu_online, build_quiesce_checklist,
    pick_migration_target, take_cpu_offline,
};
pub use registry::{CpuHotplugRegistry, is_valid_cpu_id};
pub use state::{
    BOOT_CPU_ID, CpuArch, CpuState, CpuTopologyEntry, FirmwareCpuKind, HotplugError, HotplugStep,
    MADT_CPU_ENABLED, MADT_CPU_ONLINE_CAPABLE, MADT_LAPIC_X2APIC_SENTINEL, MAX_HOTPLUG_CPUS,
    MPIDR_AFFINITY_MASK, can_begin_offline, can_begin_online, classify_fdt_cpu_status,
    classify_madt_cpu_flags, classify_madt_lapic, cpu_bit, is_valid_transition,
    mask_mpidr_affinity, masks_invariant_ok,
};

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    struct MockOps {
        log: Vec<HotplugStep>,
        fail_on: Option<HotplugStep>,
        irqs: usize,
        tasks: usize,
    }

    impl MockOps {
        fn new(irqs: usize, tasks: usize) -> Self {
            Self {
                log: Vec::new(),
                fail_on: None,
                irqs,
                tasks,
            }
        }

        fn failing(step: HotplugStep) -> Self {
            Self {
                log: Vec::new(),
                fail_on: Some(step),
                irqs: 3,
                tasks: 4,
            }
        }

        fn record(&mut self, step: HotplugStep) -> Result<(), HotplugError> {
            self.log.push(step);
            if self.fail_on == Some(step) {
                Err(HotplugError::FirmwareError)
            } else {
                Ok(())
            }
        }
    }

    impl CpuHotplugOps for MockOps {
        fn power_on_cpu(&mut self, _cpu: usize, _hw_id: u64) -> Result<(), HotplugError> {
            self.record(HotplugStep::PowerOn)
        }
        fn init_percpu(&mut self, _cpu: usize) -> Result<(), HotplugError> {
            self.record(HotplugStep::PerCpuInit)
        }
        fn enable_irqs(&mut self, _cpu: usize) -> Result<(), HotplugError> {
            self.record(HotplugStep::IrqEnable)
        }
        fn attach_scheduler(&mut self, _cpu: usize) -> Result<(), HotplugError> {
            self.record(HotplugStep::SchedAttach)
        }
        fn quiesce_and_migrate_irqs(
            &mut self,
            _victim: usize,
            _target: usize,
        ) -> Result<usize, HotplugError> {
            self.record(HotplugStep::QuiesceIrqs)?;
            Ok(self.irqs)
        }
        fn drain_runqueue(
            &mut self,
            _victim: usize,
            _target: usize,
        ) -> Result<usize, HotplugError> {
            self.record(HotplugStep::MigrateRunqueue)?;
            Ok(self.tasks)
        }
        fn teardown_percpu(&mut self, _victim: usize) -> Result<(), HotplugError> {
            self.record(HotplugStep::TeardownPerCpu)
        }
        fn power_off_cpu(&mut self, _victim: usize) -> Result<(), HotplugError> {
            self.record(HotplugStep::PowerOff)
        }
    }

    #[test]
    fn madt_and_fdt_classification() {
        assert_eq!(classify_madt_cpu_flags(0), FirmwareCpuKind::Unusable);
        assert_eq!(
            classify_madt_cpu_flags(MADT_CPU_ENABLED),
            FirmwareCpuKind::BootEnabled
        );
        assert_eq!(
            classify_madt_cpu_flags(MADT_CPU_ONLINE_CAPABLE),
            FirmwareCpuKind::HotAddCandidate
        );
        assert_eq!(
            classify_madt_lapic(MADT_LAPIC_X2APIC_SENTINEL, MADT_CPU_ENABLED),
            FirmwareCpuKind::Unusable
        );
        assert_eq!(classify_fdt_cpu_status(None), FirmwareCpuKind::BootEnabled);
        assert_eq!(
            classify_fdt_cpu_status(Some("okay")),
            FirmwareCpuKind::BootEnabled
        );
        assert_eq!(
            classify_fdt_cpu_status(Some("disabled")),
            FirmwareCpuKind::HotAddCandidate
        );
        assert_eq!(
            classify_fdt_cpu_status(Some("reserved")),
            FirmwareCpuKind::Unusable
        );
        assert_eq!(mask_mpidr_affinity(0xFFFF_00FF_0102_0304), 0x00FF_0002_0304);
    }

    #[test]
    fn online_and_offline_happy_path() {
        let reg = CpuHotplugRegistry::new_with_boot_cpu();
        reg.register_present(1).unwrap();
        reg.register_present(2).unwrap();

        let mut ops = MockOps::new(5, 7);
        bring_cpu_online(&reg, 1, 0x10, &mut ops).unwrap();
        bring_cpu_online(&reg, 2, 0x20, &mut ops).unwrap();
        assert_eq!(reg.online_mask(), 0b111);
        assert_eq!(reg.active_routing_mask(), 0b111);
        assert!(reg.is_consistent());

        ops.log.clear();
        let report = take_cpu_offline(&reg, 2, Some(1), &mut ops).unwrap();
        assert_eq!(
            report,
            OfflineReport {
                victim: 2,
                target: 1,
                irqs_migrated: 5,
                tasks_migrated: 7,
            }
        );
        assert_eq!(
            ops.log.as_slice(),
            &[
                HotplugStep::QuiesceIrqs,
                HotplugStep::MigrateRunqueue,
                HotplugStep::TeardownPerCpu,
                HotplugStep::PowerOff,
            ]
        );
        assert_eq!(reg.online_mask(), 0b011);
        assert_eq!(reg.draining_mask(), 0);
        assert!(reg.is_consistent());
    }

    #[test]
    fn offline_boot_and_last_cpu_rejected() {
        let reg = CpuHotplugRegistry::new_with_boot_cpu();
        let mut ops = MockOps::new(0, 0);
        assert_eq!(
            take_cpu_offline(&reg, BOOT_CPU_ID, None, &mut ops),
            Err(HotplugError::BootCpuProtected)
        );
        assert_eq!(
            can_begin_offline(0b11, 0b10, 0, 1),
            Err(HotplugError::LastOnlineCpu)
        );
        assert_eq!(
            can_begin_offline(0b111, 0b110, 0b010, 2),
            Err(HotplugError::LastOnlineCpu)
        );
        assert!(reg.is_consistent());
    }

    #[test]
    fn rollback_on_online_and_offline_failures() {
        let reg = CpuHotplugRegistry::new_with_boot_cpu();
        reg.register_present(1).unwrap();

        let mut fail_irq = MockOps::failing(HotplugStep::IrqEnable);
        assert_eq!(
            bring_cpu_online(&reg, 1, 1, &mut fail_irq),
            Err(HotplugError::FirmwareError)
        );
        assert!(!reg.is_online(1));
        assert_eq!(
            fail_irq.log.as_slice(),
            &[
                HotplugStep::PowerOn,
                HotplugStep::PerCpuInit,
                HotplugStep::IrqEnable,
                HotplugStep::TeardownPerCpu,
                HotplugStep::PowerOff,
            ]
        );

        let mut ok_ops = MockOps::new(2, 2);
        bring_cpu_online(&reg, 1, 1, &mut ok_ops).unwrap();

        let mut fail_drain = MockOps::failing(HotplugStep::MigrateRunqueue);
        assert_eq!(
            take_cpu_offline(&reg, 1, Some(0), &mut fail_drain),
            Err(HotplugError::FirmwareError)
        );
        assert!(reg.is_online(1));
        assert_eq!(reg.draining_mask(), 0);
        assert!(reg.is_consistent());
    }
}
