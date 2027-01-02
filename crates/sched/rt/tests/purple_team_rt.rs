// SPDX-License-Identifier: MIT
//! Independent purple-team tests and unconstrained Kani non-regression proofs
//! for `elysia-rt` (Wave 56 Track 56D, DAB-3763).

#![forbid(unsafe_code)]

use rt::{
    RtError,
    arinc653::slot_remaining_ns,
    cbs::{CBS_BANDWIDTH_SCALE, CbsParams, CbsServerState, admission_check, pair_fits_exact},
    fault_policy::{
        AtomicPartitionBudget, FaultAction, FaultOutcome, FaultPolicyConfig, PartitionFaultState,
    },
    memguard::{
        AggregateAdmission, CoreBudget, CoreMonitor, CoreRegulator, MAX_MEMGUARD_CORES,
        MemGuardConfig, PmuSupport, Regulation, budget_rate_tx_per_sec,
    },
    partition::{
        MAX_PARTITIONS, MAX_WINDOWS, MajorFrameSchedule, PartitionAclMatrix, PartitionId,
        TimeWindow,
    },
    rt_executor::{LockOutcome, RtAsyncExecutor, TaskSlot},
};

#[test]
fn pt_acl_matrix_capability_escape_and_out_of_range_denial() {
    let mut acl = PartitionAclMatrix::deny_all();
    for s in 0..MAX_PARTITIONS as u16 {
        let src = PartitionId(s);
        for d in 0..MAX_PARTITIONS as u16 {
            let dst = PartitionId(d);
            if s == d {
                assert!(acl.can_ipc(src, dst));
                assert_eq!(acl.check_ipc(src, dst), Ok(()));
            } else {
                assert!(!acl.can_ipc(src, dst));
                assert_eq!(acl.check_ipc(src, dst), Err(RtError::CrossPartitionDenied));
            }
        }
    }

    // Out-of-range IDs must fail closed even when src == dst.
    for oob in [MAX_PARTITIONS as u16, MAX_PARTITIONS as u16 + 1, u16::MAX] {
        let id = PartitionId(oob);
        assert!(!acl.can_ipc(id, id));
        assert_eq!(acl.check_ipc(id, id), Err(RtError::CrossPartitionDenied));
        assert_eq!(
            acl.authorize(id, PartitionId(0)),
            Err(RtError::CapacityExceeded)
        );
        assert_eq!(
            acl.authorize(PartitionId(0), id),
            Err(RtError::CapacityExceeded)
        );
        assert_eq!(
            acl.revoke(id, PartitionId(0)),
            Err(RtError::CapacityExceeded)
        );
    }

    // One-way grant must not leak reverse or transitive access.
    acl.authorize(PartitionId(1), PartitionId(2))
        .expect("authorize 1->2");
    assert!(acl.can_ipc(PartitionId(1), PartitionId(2)));
    assert!(!acl.can_ipc(PartitionId(2), PartitionId(1)));
    assert!(!acl.can_ipc(PartitionId(1), PartitionId(3)));
    acl.revoke(PartitionId(1), PartitionId(2))
        .expect("revoke 1->2");
    assert!(!acl.can_ipc(PartitionId(1), PartitionId(2)));
}

#[test]
fn pt_major_frame_schedule_rejects_overlap_dup_oob_and_zero() {
    let p0 = PartitionId::new(0).expect("p0");
    let p1 = PartitionId::new(1).expect("p1");
    let w0 = TimeWindow {
        partition: p0,
        start_ns: 0,
        end_ns: 100,
    };

    assert_eq!(
        MajorFrameSchedule::new(0, &[w0]),
        Err(RtError::InvalidSchedule)
    );
    assert_eq!(
        MajorFrameSchedule::new(100, &[]),
        Err(RtError::InvalidSchedule)
    );
    assert_eq!(
        MajorFrameSchedule::new(
            100,
            &[TimeWindow {
                partition: p0,
                start_ns: 50,
                end_ns: 50,
            }],
        ),
        Err(RtError::ZeroDurationWindow)
    );
    assert_eq!(
        MajorFrameSchedule::new(99, &[w0],),
        Err(RtError::WindowExceedsMajorFrame)
    );
    assert_eq!(
        MajorFrameSchedule::new(
            200,
            &[
                w0,
                TimeWindow {
                    partition: p1,
                    start_ns: 99,
                    end_ns: 150,
                },
            ],
        ),
        Err(RtError::OverlappingWindow)
    );
    assert_eq!(
        MajorFrameSchedule::new(
            200,
            &[
                w0,
                TimeWindow {
                    partition: p0,
                    start_ns: 100,
                    end_ns: 200,
                },
            ],
        ),
        Err(RtError::DuplicatePartitionId)
    );
    let too_many = [w0; MAX_WINDOWS + 1];
    assert_eq!(
        MajorFrameSchedule::new(1000, &too_many),
        Err(RtError::CapacityExceeded)
    );
    assert_eq!(slot_remaining_ns(100, 100), None);
    assert_eq!(slot_remaining_ns(99, 100), Some(1));
    assert_eq!(slot_remaining_ns(u64::MAX, 100), None);
}

#[test]
fn pt_cbs_admission_overflow_and_max_util_bounds() {
    let invalid = [
        CbsParams {
            runtime_ns: 0,
            period_ns: 100,
        },
        CbsParams {
            runtime_ns: 10,
            period_ns: 0,
        },
        CbsParams {
            runtime_ns: 101,
            period_ns: 100,
        },
    ];
    for p in invalid {
        assert_eq!(p.validate(), Err(RtError::InvalidCbsParams));
        assert_eq!(CbsServerState::new(p, 0), Err(RtError::InvalidCbsParams));
    }

    let ok_task = CbsParams {
        runtime_ns: 1,
        period_ns: 3,
    };
    assert_eq!(
        admission_check(&[ok_task], 0),
        Err(RtError::BandwidthExceeded)
    );
    assert_eq!(
        admission_check(&[ok_task], CBS_BANDWIDTH_SCALE + 1),
        Err(RtError::BandwidthExceeded)
    );

    // 1/3 + 2/3 == 1 fits exact cross-multiplication, while ceiling sum exceeds 1_000_000.
    let two_thirds = CbsParams {
        runtime_ns: 2,
        period_ns: 3,
    };
    assert_eq!(
        pair_fits_exact(ok_task, two_thirds, CBS_BANDWIDTH_SCALE),
        Ok(true)
    );
    assert_eq!(
        admission_check(&[ok_task, two_thirds], CBS_BANDWIDTH_SCALE),
        Err(RtError::BandwidthExceeded)
    );

    // Huge periods must fail closed instead of wrapping u128 multiplication.
    let huge = CbsParams {
        runtime_ns: u64::MAX,
        period_ns: u64::MAX,
    };
    assert_eq!(
        pair_fits_exact(huge, huge, CBS_BANDWIDTH_SCALE),
        Err(RtError::InvalidCbsParams)
    );
}

#[test]
fn pt_memguard_aggregate_admission_bypass_attempts() {
    assert_eq!(budget_rate_tx_per_sec(10, 0), None);
    assert_eq!(budget_rate_tx_per_sec(u64::MAX, 1), None);
    assert_eq!(budget_rate_tx_per_sec(0, 100), Some(0));

    let mut agg = AggregateAdmission::new(1_000_000_000);
    assert_eq!(
        agg.try_admit(MAX_MEMGUARD_CORES, 10, 1_000, true),
        Err(RtError::InvalidCoreBinding)
    );
    assert_eq!(
        agg.try_admit(0, 0, 1_000, true),
        Err(RtError::InvalidSchedule)
    );
    assert_eq!(agg.try_admit(0, 10, 0, true), Err(RtError::InvalidSchedule));
    assert_eq!(
        agg.try_admit(0, u64::MAX, 1, true),
        Err(RtError::BandwidthExceeded)
    );

    // Short-period rounding up prevents fractional-rate bypass.
    let r0 = agg.try_admit(0, 1, 3, true).expect("admit core 0");
    assert_eq!(r0, 333_333_334);
    assert!(agg.try_admit(1, 1, 3, true).is_ok());
    assert!(agg.try_admit(2, 1, 3, true).is_err());
    assert_eq!(agg.set_ceiling(100), Err(RtError::BandwidthExceeded));
    assert_eq!(agg.ceiling_tx_per_sec(), 1_000_000_000);

    // Regulated core saturates on u64::MAX delta and never wraps unthrottled.
    let mut reg = CoreRegulator::new(CoreBudget {
        budget: 100,
        regulated: true,
    });
    assert_eq!(reg.account(u64::MAX), Regulation::Throttled);
    assert_eq!(reg.account(1), Regulation::Throttled);
    assert!(reg.is_throttled());

    // CoreMonitor::arm rejects unusable PMU and undersized counters.
    let cfg = MemGuardConfig::new(
        1_000_000,
        500,
        &[CoreBudget {
            budget: 500,
            regulated: true,
        }],
    )
    .expect("memguard cfg");
    assert_eq!(
        CoreMonitor::arm(&cfg, 0, PmuSupport::Unavailable, 0),
        Err(RtError::MemGuardUnavailable)
    );
    assert_eq!(
        CoreMonitor::arm(&cfg, 0, PmuSupport::CountOnly { counter_bits: 32 }, 0),
        Err(RtError::MemGuardUnavailable)
    );
    assert_eq!(
        CoreMonitor::arm(&cfg, 0, PmuSupport::Overflow { counter_bits: 0 }, 0),
        Err(RtError::MemGuardUnavailable)
    );
    assert_eq!(
        CoreMonitor::arm(&cfg, 0, PmuSupport::Overflow { counter_bits: 65 }, 0),
        Err(RtError::MemGuardUnavailable)
    );
    assert_eq!(
        CoreMonitor::arm(&cfg, 0, PmuSupport::Overflow { counter_bits: 8 }, 0),
        Err(RtError::MemGuardUnavailable)
    );
    let mut mon =
        CoreMonitor::arm(&cfg, 0, PmuSupport::Overflow { counter_bits: 32 }, 0).expect("arm");
    assert_eq!(mon.overflow(0), Regulation::Throttled);
    assert!(!mon.may_dispatch_best_effort());
}

#[test]
fn pt_fault_policy_quarantine_and_atomic_budget_clamping() {
    let mut kill_st = PartitionFaultState::new(
        FaultPolicyConfig {
            action: FaultAction::KillPartition,
            max_recoveries_in_window: 10,
            window_ns: 1_000,
        },
        0,
    )
    .expect("kill state");
    assert_eq!(kill_st.record_fault(1), FaultOutcome::Killed);
    assert!(kill_st.is_quarantined());
    assert_eq!(kill_st.record_fault(u64::MAX), FaultOutcome::Quarantined);

    let budget = AtomicPartitionBudget::new(u64::MAX);
    assert_eq!(budget.snapshot(), ((1u64 << 63) - 1, false));
    budget.replenish(u64::MAX).expect("clamped replenish");
    assert_eq!(budget.snapshot(), ((1u64 << 63) - 1, false));
    budget.quarantine();
    assert_eq!(budget.try_consume(1), Err(RtError::Quarantined));
    assert_eq!(budget.replenish(10), Err(RtError::Quarantined));
}

#[test]
fn pt_rt_executor_pip_bounds_and_invalid_unlock_denied() {
    let mut exec: RtAsyncExecutor<4, 2> = RtAsyncExecutor::new();
    let params = CbsParams {
        runtime_ns: 1_000,
        period_ns: 10_000,
    };
    let low = exec.spawn(10, params, 0).expect("low");
    let high = exec.spawn(20, params, 0).expect("high");

    assert_eq!(exec.try_lock(2, low), Err(RtError::CapacityExceeded));
    assert_eq!(
        exec.try_lock(0, TaskSlot(4)),
        Err(RtError::CapacityExceeded)
    );
    assert_eq!(exec.try_lock(0, low), Ok(LockOutcome::Acquired));
    assert_eq!(exec.unlock(0, high), Err(RtError::InvalidSchedule));
    assert_eq!(
        exec.try_lock(0, high),
        Ok(LockOutcome::Blocked { owner: low })
    );
    assert_eq!(
        exec.task_meta(low).expect("low meta").effective_priority,
        20
    );
    exec.cancel_task(high).expect("cancel high");
    assert_eq!(
        exec.task_meta(low).expect("low meta").effective_priority,
        10
    );
    assert_eq!(exec.unlock(0, low), Ok(None));
}

#[cfg(kani)]
mod kani_purple_team {
    use super::*;

    #[kani::proof]
    fn kani_pt_acl_out_of_range_always_denied() {
        let s: u16 = kani::any();
        let d: u16 = kani::any();
        let acl = PartitionAclMatrix::deny_all();
        if (s as usize) >= MAX_PARTITIONS || (d as usize) >= MAX_PARTITIONS {
            assert!(!acl.can_ipc(PartitionId(s), PartitionId(d)));
            assert_eq!(
                acl.check_ipc(PartitionId(s), PartitionId(d)),
                Err(RtError::CrossPartitionDenied)
            );
        }
    }

    #[kani::proof]
    fn kani_pt_memguard_rate_no_overflow() {
        let budget: u64 = kani::any();
        let period_ns: u64 = kani::any();
        if let Some(rate) = budget_rate_tx_per_sec(budget, period_ns) {
            assert!(period_ns > 0);
            if budget == 0 {
                assert_eq!(rate, 0);
            } else {
                assert!(rate >= 1);
            }
        }
    }

    #[kani::proof]
    fn kani_pt_memguard_regulated_u64_max_throttles() {
        let budget: u64 = kani::any();
        let mut reg = CoreRegulator::new(CoreBudget {
            budget,
            regulated: true,
        });
        assert_eq!(reg.account(u64::MAX), Regulation::Throttled);
        assert!(reg.is_throttled());
    }

    #[kani::proof]
    fn kani_pt_atomic_budget_high_bit_clamped() {
        let initial: u64 = kani::any();
        let b = AtomicPartitionBudget::new(initial);
        let (val, quarantined) = b.snapshot();
        assert!(!quarantined);
        assert!(val < (1u64 << 63));
    }
}
