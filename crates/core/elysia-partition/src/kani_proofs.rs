//! Zero-`kani::assume` bounded model-checking proofs for `elysia-partition` (`DAB-222`).

use crate::amc20_193::{
    Amc20193Registry, AmcViolation, AtomicInterferenceLatch, InterferenceChannel,
    InterferenceState, MitigationStrategy, SharedResourceKind,
};
use crate::tump::{
    PartitionArch, PartitionDomainDescriptor, TuMpError, TuMpModeConfig, TuMpScheduleValidator,
};
use rt::cache_partition::Criticality;
use rt::multicore::{CoreMask, MultiCoreSchedule};
use rt::partition::PartitionId;

#[kani::proof]
fn kani_amp_core_isolation_rejects_overlap() {
    let m1: u32 = kani::any();
    let m2: u32 = kani::any();
    let d1 = PartitionDomainDescriptor {
        partition: PartitionId(1),
        arch: PartitionArch::Amp,
        criticality: Criticality::Safety,
        cores: CoreMask(m1),
        clos_id: 1,
        bandwidth_budget: 100,
        wcet_ns: 10,
        deadline_ns: 100,
        interference_ceiling_ns: 90,
    };
    let d2 = PartitionDomainDescriptor {
        partition: PartitionId(2),
        arch: PartitionArch::Bmp,
        criticality: Criticality::BestEffort,
        cores: CoreMask(m2),
        clos_id: 2,
        bandwidth_budget: 100,
        wcet_ns: 10,
        deadline_ns: 100,
        interference_ceiling_ns: 90,
    };
    let sched = MultiCoreSchedule::new(100, 32, &[0], &[]).unwrap();
    let res = TuMpScheduleValidator::validate(TuMpModeConfig::STRICT, &sched, &[d1, d2]);
    if m1 == 0 || m2 == 0 || m1.count_ones() != 1 {
        assert_eq!(res, Err(TuMpError::InvalidCoreMask));
    } else if (m1 & m2) != 0 {
        assert_eq!(res, Err(TuMpError::CoreOverlapViolation));
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_amc20_193_unmitigated_or_unverified_channel_rejected() {
    let strategy_tag: u8 = kani::any();
    let strategy = match strategy_tag {
        0 => MitigationStrategy::HardwarePartitioned,
        1 => MitigationStrategy::SoftwareColoured,
        2 => MitigationStrategy::TimeMultiplexed,
        3 => MitigationStrategy::BandwidthRegulated,
        _ => MitigationStrategy::Disabled,
    };
    let verified: bool = kani::any();
    let contenders: u32 = kani::any();
    let mut reg = Amc20193Registry::new();
    let channel = InterferenceChannel {
        resource: SharedResourceKind::DramBus,
        contenders: CoreMask(contenders),
        strategy,
        worst_case_delay_ns: 10,
        verified,
    };
    if contenders == 0 {
        assert_eq!(reg.register(channel), Err(AmcViolation::InvalidConfig));
        return;
    }
    assert!(reg.register(channel).is_ok());
    assert_eq!(reg.len(), 1);
    let domain = PartitionDomainDescriptor {
        partition: PartitionId(1),
        arch: PartitionArch::Amp,
        criticality: Criticality::Safety,
        cores: CoreMask(0b0001),
        clos_id: 1,
        bandwidth_budget: 100,
        wcet_ns: 10,
        deadline_ns: 100,
        interference_ceiling_ns: 50,
    };
    let out = reg.assess(&[domain], None, None);
    let shared_with_other = (contenders & !0b0001u32) != 0;
    let intersects_safety = (contenders & 0b0001u32) != 0;
    if intersects_safety && shared_with_other && strategy == MitigationStrategy::Disabled {
        assert_eq!(out, Err(AmcViolation::UnmitigatedSafetyChannel));
    } else if intersects_safety && shared_with_other && !verified {
        assert_eq!(out, Err(AmcViolation::UnverifiedMitigation));
    } else {
        assert!(out.is_ok());
    }
}

#[kani::proof]
fn kani_interference_sum_overflow_or_over_deadline_fails_closed() {
    let wcet_ns: u64 = kani::any();
    let d1: u64 = kani::any();
    let d2: u64 = kani::any();
    let deadline_ns: u64 = kani::any();
    let ceil: u64 = kani::any();
    let mut reg = Amc20193Registry::new();
    reg.register(InterferenceChannel {
        resource: SharedResourceKind::L3Cache,
        contenders: CoreMask(0b11),
        strategy: MitigationStrategy::HardwarePartitioned,
        worst_case_delay_ns: d1,
        verified: true,
    })
    .unwrap();
    reg.register(InterferenceChannel {
        resource: SharedResourceKind::DramBus,
        contenders: CoreMask(0b11),
        strategy: MitigationStrategy::BandwidthRegulated,
        worst_case_delay_ns: d2,
        verified: true,
    })
    .unwrap();
    let domain = PartitionDomainDescriptor {
        partition: PartitionId(1),
        arch: PartitionArch::Amp,
        criticality: Criticality::Safety,
        cores: CoreMask(0b01),
        clos_id: 1,
        bandwidth_budget: 100,
        wcet_ns,
        deadline_ns,
        interference_ceiling_ns: ceil,
    };
    let res = reg.assess(&[domain], None, None);
    let sum = d1.checked_add(d2);
    let total = sum.and_then(|s| wcet_ns.checked_add(s));
    match (sum, total) {
        (Some(s), Some(t)) if s <= ceil && t <= deadline_ns => assert!(res.is_ok()),
        _ => assert_eq!(res, Err(AmcViolation::WcetInterferenceExceeded)),
    }
}

#[kani::proof]
fn kani_atomic_interference_latch_is_monotonic() {
    let latch = AtomicInterferenceLatch::new();
    let first_fault: bool = kani::any();
    let s1 = if first_fault {
        latch.latch_fault()
    } else {
        latch.escalate_throttled()
    };
    let second_fault: bool = kani::any();
    let s2 = if second_fault {
        latch.latch_fault()
    } else {
        latch.escalate_throttled()
    };
    assert!((s2 as u8) >= (s1 as u8));
    if s1 == InterferenceState::FaultLatched {
        assert_eq!(s2, InterferenceState::FaultLatched);
    }
}
