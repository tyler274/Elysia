//! Pure-safe integration tests and latency benchmarks for `elysia-sched-partition`.

#![forbid(unsafe_code)]

use cpu::{
    fault_recovery::{FaultPolicy, RecoveryDecision},
    partition::{HealthStatus, PartitionCaps, PartitionId, PartitionQosPolicy},
};
use elymalloc_core::{ArenaConfig, ArenaQuota};
use partition::{
    CbsChargeResult, Checkpoint, MAX_PARTITIONS, PartitionReportRow, PartitionRtErrorKind,
    PartitionTable, build_policy_budgets, charge_cbs_server, format_partition_report_row,
    is_valid_user_addr, pack_qos_ids, to_rt_partition_id, unpack_qos_ids,
};
use rt::cbs::{CbsParams, CbsServerState};
use std::{sync::Arc, time::Instant};

fn percentile_ns(samples: &mut [u64], pct_num: usize, pct_den: usize) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let idx = samples.len().saturating_mul(pct_num) / pct_den;
    samples[idx.min(samples.len() - 1)]
}

#[test]
fn bench_checkpoint_quota_save_and_sibling_isolation() {
    const ROUNDS: usize = 2048;
    let part_a = Arc::new(ArenaQuota::new(ArenaConfig::partition(64)));
    let part_b = Arc::new(ArenaQuota::new(ArenaConfig::partition(64)));
    let mut slot_a = None;
    let mut slot_b = None;
    let mut samples = Vec::with_capacity(ROUNDS);

    for i in 0..ROUNDS {
        let t0 = Instant::now();
        Checkpoint::save(&mut slot_a, &part_a, [i as u64; 8]).unwrap();
        samples.push(t0.elapsed().as_nanos() as u64);
    }

    assert_eq!(part_a.stats().alloc_count, 1);
    assert_eq!(part_a.stats().live_bytes, 64);
    assert!(Checkpoint::save(&mut slot_b, &part_a, [0u64; 8]).is_err());
    assert!(slot_b.is_none());
    Checkpoint::save(&mut slot_b, &part_b, [9u64; 8]).unwrap();
    assert_eq!(part_b.stats().live_bytes, 64);

    let p50 = percentile_ns(&mut samples, 50, 100);
    let p95 = percentile_ns(&mut samples, 95, 100);
    let p99 = percentile_ns(&mut samples, 99, 100);
    let max = percentile_ns(&mut samples, 100, 100);
    println!(
        "[bench][partition] checkpoint_save_ns: rounds={ROUNDS} p50={p50} p95={p95} p99={p99} max={max}"
    );

    drop(slot_a);
    drop(slot_b);
    assert_eq!(part_a.stats().live_bytes, 0);
    assert_eq!(part_b.stats().live_bytes, 0);
}

#[test]
fn bench_cbs_charge_dispatch_and_throttle() {
    const ROUNDS: usize = 2048;
    let params = CbsParams {
        runtime_ns: 2_000_000,
        period_ns: 10_000_000,
    };
    let mut srv = CbsServerState::new(params, 0).unwrap();
    let mut samples = Vec::with_capacity(ROUNDS);
    let mut throttled_count = 0usize;
    let mut now_ns = 0u64;

    for _ in 0..ROUNDS {
        now_ns = now_ns.saturating_add(500_000);
        let t0 = Instant::now();
        let (decision, _) = charge_cbs_server(&mut srv, now_ns, 500_000);
        samples.push(t0.elapsed().as_nanos() as u64);
        if matches!(decision, CbsChargeResult::Throttled { .. }) {
            throttled_count += 1;
        }
    }

    assert!(
        throttled_count > 0,
        "expected CBS server throttling under 100% demand"
    );
    let p50 = percentile_ns(&mut samples, 50, 100);
    let p95 = percentile_ns(&mut samples, 95, 100);
    let p99 = percentile_ns(&mut samples, 99, 100);
    let max = percentile_ns(&mut samples, 100, 100);
    println!(
        "[bench][partition] cbs_charge_ns: rounds={ROUNDS} throttled={throttled_count} p50={p50} p95={p95} p99={p99} max={max}"
    );
}

#[test]
fn bench_fault_policy_budget_and_restart_ceiling() {
    let (mut fail_closed, _) = build_policy_budgets(FaultPolicy::FailClosed, 10);
    assert_eq!(
        fail_closed.record_fault(100),
        RecoveryDecision::EscalateFailClosed
    );

    let (mut cp_budget, cp_cfg) = build_policy_budgets(FaultPolicy::SafeResumeCheckpoint, 0);
    assert_eq!(cp_cfg.max_recoveries_in_window, 8);
    for i in 0..8u64 {
        assert_eq!(cp_budget.record_fault(1_000 + i), RecoveryDecision::Allow);
    }
    assert_eq!(
        cp_budget.record_fault(1_010),
        RecoveryDecision::EscalateFailClosed
    );
    // Advancing past the recovery window permits recovery again.
    assert_eq!(
        cp_budget.record_fault(1_000 + cp_cfg.window_ns + 1),
        RecoveryDecision::Allow
    );

    let (mut restart_budget, rs_cfg) = build_policy_budgets(FaultPolicy::RestartPartition, 0);
    assert_eq!(rs_cfg.max_recoveries_in_window, 4);
    for i in 0..4u64 {
        assert_eq!(
            restart_budget.record_fault(2_000 + i),
            RecoveryDecision::Allow
        );
    }
    assert_eq!(
        restart_budget.record_fault(2_010),
        RecoveryDecision::EscalateFailClosed
    );
}

#[test]
fn bench_partition_table_snapshot_reuse_and_saturation() {
    const ROUNDS: usize = 64;
    let mut table = PartitionTable::new();
    table.insert(PartitionId::ROOT.raw(), true);
    for i in 1..MAX_PARTITIONS {
        table.insert(i as u32, i % 2 == 0);
    }
    assert!(table.is_full());
    assert_eq!(table.alloc_id(), None);

    let mut live_buf = Vec::with_capacity(MAX_PARTITIONS);
    let initial_cap = live_buf.capacity();
    let mut samples = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        table.snapshot_live_into(&mut live_buf, |&alive| alive.then_some(1u32));
        samples.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(live_buf.capacity(), initial_cap);
    }

    let p50 = percentile_ns(&mut samples, 50, 100);
    let p95 = percentile_ns(&mut samples, 95, 100);
    let p99 = percentile_ns(&mut samples, 99, 100);
    let max = percentile_ns(&mut samples, 100, 100);
    println!(
        "[bench][partition] table_snapshot_ns: rounds={ROUNDS} live={} p50={p50} p95={p95} p99={p99} max={max}",
        live_buf.len()
    );

    table.reap(|&alive| alive);
    assert!(table.len() < MAX_PARTITIONS);
    assert!(table.alloc_id().is_some());
}

#[test]
fn bench_qos_pack_addr_and_report_formatting() {
    const ROUNDS: usize = 4096;
    let mut out = String::with_capacity(512);
    let init_cap = out.capacity();
    let mut samples = Vec::with_capacity(ROUNDS);

    for i in 0..ROUNDS {
        let clos = (i % 16) as u16;
        let rmid = (i % 64) as u16;
        let t0 = Instant::now();
        let packed = pack_qos_ids(clos, rmid);
        let unpacked = unpack_qos_ids(packed);
        samples.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(unpacked, (clos, rmid));
        assert!(is_valid_user_addr(0x1000 + i as u64, 0x8000_0000_0000));
        assert!(!is_valid_user_addr(0x8000_0000_0000, 0x8000_0000_0000));
    }
    assert_eq!(
        to_rt_partition_id(u32::from(u16::MAX) + 1),
        Err(PartitionRtErrorKind::InvalidValue)
    );

    for i in 0..16u32 {
        out.clear();
        format_partition_report_row(
            &mut out,
            &PartitionReportRow {
                id: i,
                name: "bench",
                owner_tgid: u64::from(i),
                health: HealthStatus::default(),
                policy: FaultPolicy::FailClosed,
                caps: PartitionCaps::USER_DEFAULT,
                qos: PartitionQosPolicy::default(),
                cache_exclusive: false,
                heap_live_bytes: 0,
                heap_max_bytes: 1024,
                checkpoint_rejections: 0,
                rt_quarantined: false,
                rt_faults: 0,
                rt_budget: 1000,
                cbs_replenishments: 1,
                cbs_throttled: false,
            },
        )
        .unwrap();
        assert_eq!(out.capacity(), init_cap);
    }

    let p50 = percentile_ns(&mut samples, 50, 100);
    let p95 = percentile_ns(&mut samples, 95, 100);
    let p99 = percentile_ns(&mut samples, 99, 100);
    let max = percentile_ns(&mut samples, 100, 100);
    println!(
        "[bench][partition] qos_pack_ns: rounds={ROUNDS} p50={p50} p95={p95} p99={p99} max={max}"
    );
}
