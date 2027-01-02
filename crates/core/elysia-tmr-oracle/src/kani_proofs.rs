//! Zero-`kani::assume` bounded model-checking proofs for `elysia-tmr-oracle` (`DAB-259`).

use crate::oracle::{
    AtomicOracleLatch, OracleFrameVerdict, OracleState, TmrVmOracle, VmFaultInjection, VmFaultKind,
};
use crate::telemetry::{ConsensusCycleInput, ConsensusTelemetry, DEFAULT_CLOCK_PRECISION_NS};
use crate::wcet::{WcetBudget, WcetEvaluator, WcetVerdict};

#[kani::proof]
#[kani::unwind(5)]
fn kani_tmr_single_fault_always_masked() {
    let base: i64 = kani::any();
    let vm_idx: u8 = kani::any();
    let mask: i64 = kani::any();
    let target = match vm_idx {
        0 => 0,
        1 => 1,
        _ => 2,
    };
    let mut oracle = TmrVmOracle::new_strict();
    let inj = VmFaultInjection {
        vm_index: target,
        kind: VmFaultKind::BitFlip { mask },
        active_from_frame: 0,
        active_until_frame: 0,
    };
    let verdict = oracle.step_tmr_frame(0, base, [Some(inj), None]);
    match verdict {
        OracleFrameVerdict::Masked { value, .. } => assert_eq!(value, base),
        _ => panic!("single fault must always be masked by 2oo3 TMR"),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_tmr_dual_divergent_faults_fail_closed() {
    let base: i64 = kani::any();
    let m0: i64 = kani::any();
    let m1: i64 = kani::any();
    let mut oracle = TmrVmOracle::new_strict();
    let f0 = VmFaultInjection {
        vm_index: 0,
        kind: VmFaultKind::BitFlip { mask: m0 },
        active_from_frame: 0,
        active_until_frame: 0,
    };
    let f1 = VmFaultInjection {
        vm_index: 1,
        kind: VmFaultKind::BitFlip { mask: m1 },
        active_from_frame: 0,
        active_until_frame: 0,
    };
    let verdict = oracle.step_tmr_frame(0, base, [Some(f0), Some(f1)]);
    if m0 != 0 && m1 != 0 && m0 != m1 {
        assert_eq!(verdict, OracleFrameVerdict::FailSafeLatched);
        assert!(oracle.is_fail_safe());
    }
}

#[kani::proof]
fn kani_wcet_overflow_or_deadline_breach_fails_closed() {
    let wcet_ns: u64 = kani::any();
    let margin_ns: u64 = kani::any();
    let deadline_ns: u64 = kani::any();
    let obs_ns: u64 = kani::any();
    let budget = WcetBudget {
        wcet_ns,
        interference_margin_ns: margin_ns,
        deadline_ns,
        jitter_limit_ns: 0,
        min_samples: 1,
    };
    let eval = WcetEvaluator::evaluate(budget, &[obs_ns]);
    if wcet_ns == 0 {
        assert_eq!(eval.verdict, WcetVerdict::InvalidBudget);
    } else if wcet_ns.checked_add(margin_ns).is_none() {
        assert_eq!(eval.verdict, WcetVerdict::Overflow);
    } else if let Some(bound) = wcet_ns.checked_add(margin_ns) {
        if bound > deadline_ns || obs_ns > deadline_ns {
            assert_eq!(eval.verdict, WcetVerdict::DeadlineExceeded);
        } else if obs_ns > bound {
            assert_eq!(eval.verdict, WcetVerdict::MarginBreached);
        } else {
            assert_eq!(eval.verdict, WcetVerdict::WithinBound);
        }
    }
}

#[kani::proof]
fn kani_atomic_oracle_latch_is_monotonic() {
    let latch = AtomicOracleLatch::new();
    let first_fs: bool = kani::any();
    let s1 = if first_fs {
        latch.latch_failsafe()
    } else {
        latch.escalate_degraded()
    };
    let second_fs: bool = kani::any();
    let s2 = if second_fs {
        latch.latch_failsafe()
    } else {
        latch.escalate_degraded()
    };
    assert!((s2 as u8) >= (s1 as u8));
    if s1 == OracleState::FailSafe {
        assert_eq!(s2, OracleState::FailSafe);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_consensus_telemetry_masks_single_fault_and_recovers() {
    let base: i64 = kani::any();
    let vm_idx: u8 = kani::any();
    let mask: i64 = kani::any();
    let target = match vm_idx {
        0 => 0,
        1 => 1,
        _ => 2,
    };
    let mut engine = ConsensusTelemetry::new();
    let s1 = engine.step_live_cycle(ConsensusCycleInput {
        frame: 0,
        base_value: base,
        tmr_fault: Some(VmFaultInjection {
            vm_index: target,
            kind: VmFaultKind::BitFlip { mask },
            active_from_frame: 0,
            active_until_frame: 0,
        }),
        om1_values: [10, 20, 30, 999],
        om1_faulty_vm: 3,
        om1_lie_value: 777,
        om1_default: -1,
        clock_readings: [100, 102, 98, 5000],
        local_clock: 0,
        clock_precision_ns: DEFAULT_CLOCK_PRECISION_NS,
    });
    assert_eq!(s1.rounds, 1);
    assert_eq!(s1.fail_safe_latches, 0);
    assert_eq!(s1.om1_defeated, 1);
    assert!(s1.healthy);

    let s2 = engine.step_live_cycle(ConsensusCycleInput {
        frame: 1,
        base_value: base,
        tmr_fault: None,
        om1_values: [10, 20, 30, 999],
        om1_faulty_vm: 3,
        om1_lie_value: 777,
        om1_default: -1,
        clock_readings: [200, 202, 198, -4000],
        local_clock: 0,
        clock_precision_ns: DEFAULT_CLOCK_PRECISION_NS,
    });
    assert_eq!(s2.rounds, 2);
    assert_eq!(s2.fail_safe_latches, 0);
    assert_eq!(s2.om1_defeated, 2);
    assert!(s2.healthy);
    if mask != 0 {
        assert_eq!(s1.masked_faults, 1);
        assert!(s1.quarantine_active);
        assert_eq!(s2.quarantine_recoveries, 1);
        assert!(!s2.quarantine_active);
    } else {
        assert_eq!(s1.masked_faults, 0);
        assert!(!s1.quarantine_active);
        assert_eq!(s2.quarantine_recoveries, 0);
    }
}
