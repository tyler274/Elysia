//! Bounded Kani formal verification proofs for `libkernel-rt` (`RT-M2`–`RT-M5`).

use crate::cbs::{
    CBS_BANDWIDTH_SCALE, CbsParams, CbsServerState, admission_check, pair_fits_exact,
};
use crate::fault_policy::{FaultAction, FaultOutcome, FaultPolicyConfig, PartitionFaultState};
use crate::partition::{MajorFrameSchedule, PartitionAclMatrix, PartitionId, TimeWindow};

#[kani::proof]
#[kani::unwind(4)]
fn kani_major_frame_schedule_rejects_overlap_and_disjoint_lookup() {
    let major: u64 = kani::any();
    let s0: u64 = kani::any();
    let e0: u64 = kani::any();
    let s1: u64 = kani::any();
    let e1: u64 = kani::any();
    let p0: u16 = kani::any();
    let p1: u16 = kani::any();
    let t: u64 = kani::any();

    let windows = [
        TimeWindow {
            partition: PartitionId(p0),
            start_ns: s0,
            end_ns: e0,
        },
        TimeWindow {
            partition: PartitionId(p1),
            start_ns: s1,
            end_ns: e1,
        },
    ];
    if let Ok(sched) = MajorFrameSchedule::new(major, &windows) {
        assert!(major > 0);
        assert!(s0 < e0 && e0 <= s1 && s1 < e1 && e1 <= major);
        assert!(p0 != p1);
        let active = sched.active_partition_at(t);
        if t >= s0 && t < e0 {
            assert_eq!(active, Some(PartitionId(p0)));
        } else if t >= s1 && t < e1 {
            assert_eq!(active, Some(PartitionId(p1)));
        } else {
            assert_eq!(active, None);
        }
    }
}

#[kani::proof]
fn kani_partition_acl_matrix_fail_closed_unless_authorized() {
    let mut acl = PartitionAclMatrix::deny_all();
    let s: u16 = kani::any();
    let d: u16 = kani::any();
    let auth_s: u16 = kani::any();
    let auth_d: u16 = kani::any();

    let _ = acl.authorize(PartitionId(auth_s), PartitionId(auth_d));
    let allowed = acl.can_ipc(PartitionId(s), PartitionId(d));
    if s >= 32 || d >= 32 {
        assert!(!allowed);
    } else if s == d {
        assert!(allowed);
    } else if s == auth_s && d == auth_d {
        assert!(allowed);
    } else {
        assert!(!allowed);
    }
}

#[kani::proof]
fn kani_cbs_pair_fits_exact_no_overflow() {
    let r1: u64 = kani::any();
    let r2: u64 = kani::any();
    let p1 = 1000u64;
    let p2 = 1000u64;
    let max_ppm = if kani::any() {
        500_000
    } else {
        CBS_BANDWIDTH_SCALE
    };
    kani::assume(r1 > 0 && r1 <= p1 && r2 > 0 && r2 <= p2);

    let a = CbsParams {
        runtime_ns: r1,
        period_ns: p1,
    };
    let b = CbsParams {
        runtime_ns: r2,
        period_ns: p2,
    };
    let fits = pair_fits_exact(a, b, max_ppm).unwrap();
    assert_eq!(fits, (r1 + r2) * 1000 <= max_ppm);
}

#[kani::proof]
fn kani_cbs_admission_check_enforces_max_util() {
    let r1: u64 = kani::any();
    let r2: u64 = kani::any();
    let p1: u64 = if kani::any() { 1000 } else { 500 };
    let p2: u64 = if kani::any() { 1000 } else { 250 };
    let max_ppm: u64 = (kani::any::<u16>() as u64) * 16;
    kani::assume(r1 <= 1000 && r2 <= 1000);

    let a = CbsParams {
        runtime_ns: r1,
        period_ns: p1,
    };
    let b = CbsParams {
        runtime_ns: r2,
        period_ns: p2,
    };
    if let Ok(total_ppm) = admission_check(&[a, b], max_ppm) {
        assert!(max_ppm > 0 && max_ppm <= CBS_BANDWIDTH_SCALE);
        assert!(total_ppm <= max_ppm);
    }
}

#[kani::proof]
fn kani_cbs_budget_throttle_hard_isolation() {
    let runtime: u64 = kani::any();
    let period: u64 = kani::any();
    let now: u64 = kani::any();
    let elapsed: u64 = kani::any();
    let later: u64 = kani::any();
    kani::assume(runtime > 0 && runtime <= period);
    kani::assume(now < now.saturating_add(period));
    kani::assume(later >= now && later < u64::MAX - period);

    let params = CbsParams {
        runtime_ns: runtime,
        period_ns: period,
    };
    let mut srv = CbsServerState::new(params, now).unwrap();
    let initial_deadline = srv.deadline_ns;
    let throttled = srv.consume_and_check_throttle(elapsed, later);
    assert!(srv.remaining_budget_ns <= runtime);
    if elapsed >= runtime && later < initial_deadline {
        assert!(throttled);
        assert_eq!(srv.remaining_budget_ns, 0);
    } else if elapsed >= runtime && later >= initial_deadline {
        assert!(!throttled);
        assert!(srv.deadline_ns > later);
    }
}

#[kani::proof]
fn kani_fault_policy_quarantine_is_monotone() {
    let max_rec: u32 = kani::any();
    let win: u64 = kani::any();
    let t0: u64 = kani::any();
    let t1: u64 = kani::any();
    kani::assume(max_rec <= 3 && win > 0);

    let cfg = FaultPolicyConfig {
        action: FaultAction::RestartPartition,
        max_recoveries_in_window: max_rec,
        window_ns: win,
    };
    let mut st = PartitionFaultState::new(cfg, t0).unwrap();
    if max_rec == 0 {
        assert_eq!(st.record_fault(t0), FaultOutcome::Quarantined);
        assert!(st.is_quarantined());
        assert_eq!(st.record_fault(t1), FaultOutcome::Quarantined);
        assert!(st.is_quarantined());
    }
}
