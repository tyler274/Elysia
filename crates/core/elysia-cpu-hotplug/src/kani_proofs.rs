//! Bounded Kani verification harnesses for `elysia-cpu-hotplug` (zero `kani::assume`).

use crate::{
    plan::{CpuHotplugOps, bring_cpu_online, pick_migration_target, take_cpu_offline},
    registry::CpuHotplugRegistry,
    state::{
        BOOT_CPU_ID, CpuState, HotplugError, MAX_HOTPLUG_CPUS, can_begin_offline,
        classify_madt_cpu_flags, classify_madt_lapic, is_valid_transition, mask_mpidr_affinity,
        masks_invariant_ok,
    },
};

#[kani::proof]
fn proof_transition_table_rejects_illegal_jumps() {
    let states = [
        CpuState::Absent,
        CpuState::PresentOffline,
        CpuState::Starting,
        CpuState::Online,
        CpuState::Draining,
        CpuState::Quiesced,
        CpuState::Parked,
        CpuState::Faulted,
    ];
    let i: usize = kani::any();
    let j: usize = kani::any();
    let from = states[i % states.len()];
    let to = states[j % states.len()];
    let ok = is_valid_transition(from, to);
    if matches!((from, to), (CpuState::Absent, CpuState::Online)) {
        assert!(!ok);
    }
    if matches!(from, CpuState::Faulted) {
        assert!(!ok);
    }
    if matches!((from, to), (CpuState::Parked, CpuState::Draining)) {
        assert!(!ok);
    }
}

#[kani::proof]
fn proof_offline_preserves_boot_and_last_cpu() {
    let present: u64 = kani::any();
    let online: u64 = kani::any();
    let draining: u64 = kani::any();
    let victim: usize = kani::any();
    if can_begin_offline(present, online, draining, victim).is_ok() {
        assert!(victim < MAX_HOTPLUG_CPUS);
        assert!(victim != BOOT_CPU_ID);
        assert!((online & !present) == 0);
        let bit = 1u64 << victim;
        assert!((online & bit) != 0);
        assert!((draining & bit) == 0);
        assert!((online & !draining & !bit) != 0);
    }
}

#[kani::proof]
fn proof_migration_target_valid() {
    let online: u64 = kani::any();
    let draining: u64 = kani::any();
    let victim: usize = kani::any();
    let has_pref: bool = kani::any();
    let pref_raw: usize = kani::any();
    let pref = if has_pref { Some(pref_raw) } else { None };
    if let Some(target) = pick_migration_target(online, draining, victim, pref) {
        assert!(victim < MAX_HOTPLUG_CPUS);
        assert!(target < MAX_HOTPLUG_CPUS);
        assert!(target != victim);
        let bit = 1u64 << target;
        assert!((online & bit) != 0);
        assert!((draining & bit) == 0);
    }
}

#[kani::proof]
fn proof_madt_flags_and_mpidr_mask() {
    let flags: u32 = kani::any();
    let apic_id: u8 = kani::any();
    let mpidr: u64 = kani::any();
    let k1 = classify_madt_cpu_flags(flags);
    let k2 = classify_madt_lapic(apic_id, flags);
    if apic_id == 0xFF {
        assert_eq!(k2, crate::state::FirmwareCpuKind::Unusable);
    } else {
        assert_eq!(k2, k1);
    }
    let masked = mask_mpidr_affinity(mpidr);
    assert_eq!(masked & !crate::state::MPIDR_AFFINITY_MASK, 0);
}

struct FailingStepOps {
    fail_idx: u8,
}

impl CpuHotplugOps for FailingStepOps {
    fn power_on_cpu(&mut self, _cpu: usize, _hw_id: u64) -> Result<(), HotplugError> {
        if self.fail_idx == 0 {
            Err(HotplugError::FirmwareError)
        } else {
            Ok(())
        }
    }
    fn init_percpu(&mut self, _cpu: usize) -> Result<(), HotplugError> {
        if self.fail_idx == 1 {
            Err(HotplugError::FirmwareError)
        } else {
            Ok(())
        }
    }
    fn enable_irqs(&mut self, _cpu: usize) -> Result<(), HotplugError> {
        if self.fail_idx == 2 {
            Err(HotplugError::FirmwareError)
        } else {
            Ok(())
        }
    }
    fn attach_scheduler(&mut self, _cpu: usize) -> Result<(), HotplugError> {
        if self.fail_idx == 3 {
            Err(HotplugError::FirmwareError)
        } else {
            Ok(())
        }
    }
    fn quiesce_and_migrate_irqs(
        &mut self,
        _victim: usize,
        _target: usize,
    ) -> Result<usize, HotplugError> {
        if self.fail_idx == 4 {
            Err(HotplugError::QuiesceIncomplete)
        } else {
            Ok(1)
        }
    }
    fn drain_runqueue(&mut self, _victim: usize, _target: usize) -> Result<usize, HotplugError> {
        if self.fail_idx == 5 {
            Err(HotplugError::QuiesceIncomplete)
        } else {
            Ok(1)
        }
    }
    fn teardown_percpu(&mut self, _victim: usize) -> Result<(), HotplugError> {
        if self.fail_idx == 6 {
            Err(HotplugError::FirmwareError)
        } else {
            Ok(())
        }
    }
    fn power_off_cpu(&mut self, _victim: usize) -> Result<(), HotplugError> {
        if self.fail_idx == 7 {
            Err(HotplugError::FirmwareError)
        } else {
            Ok(())
        }
    }
}

#[kani::proof]
fn proof_plan_preserves_registry_invariant() {
    let fail_idx: u8 = kani::any();
    let reg = CpuHotplugRegistry::from_masks(0b111, 0b011, 0).unwrap();
    let mut ops = FailingStepOps { fail_idx };
    let _ = bring_cpu_online(&reg, 2, 2, &mut ops);
    assert!(masks_invariant_ok(
        reg.present_mask(),
        reg.online_mask(),
        reg.draining_mask()
    ));
    let _ = take_cpu_offline(&reg, 1, Some(0), &mut ops);
    assert!(masks_invariant_ok(
        reg.present_mask(),
        reg.online_mask(),
        reg.draining_mask()
    ));
}
