//! Real-time hot-path benchmarks and overflow regression tests (`DAB-3762`):
//! 1. EDF/CBS zero-miss periodic schedule + `u64::MAX` overflow fail-closed fix
//! 2. Transitive PIP priority-inversion ceiling and boost/restore latency
//! 3. MemGuard `AggregateAdmission` + `CoreMonitor` noisy-neighbor throttling
//! 4. `select_next_ready_index` periodic EDF dispatch latency (`p50`/`p95`/`p99`/`max` ns)

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use rt::RtError;
use rt::cbs::{CbsParams, CbsServerState};
use rt::memguard::{
    AggregateAdmission, CoreBudget, CoreMonitor, MemGuardConfig, NS_PER_SEC, PmuSupport,
    Regulation, budget_rate_tx_per_sec,
};
use rt::rt_exec::{
    CbsParams as ExecCbsParams, CbsState as ExecCbsState, DispatchCandidate, PipAcquire, PipError,
    PipLockId, PipLockTable, select_next_ready_index,
};

fn percentile_sorted(sorted: &[u64], num: usize, den: usize) -> u64 {
    assert!(!sorted.is_empty());
    let rank = (sorted.len() * num).div_ceil(den);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn summarize_ns(samples: &mut [u64]) -> (u64, u64, u64, u64) {
    samples.sort_unstable();
    let p50 = percentile_sorted(samples, 50, 100);
    let p95 = percentile_sorted(samples, 95, 100);
    let p99 = percentile_sorted(samples, 99, 100);
    let max = samples[samples.len() - 1];
    (p50, p95, p99, max)
}

#[test]
fn cbs_edf_zero_miss_rate_and_overflow_fail_closed() {
    const JOBS: usize = if cfg!(miri) { 4 } else { 1_000 };
    const RUNTIME_NS: u64 = 2_000_000;
    const PERIOD_NS: u64 = 10_000_000;

    let params = CbsParams {
        runtime_ns: RUNTIME_NS,
        period_ns: PERIOD_NS,
    };

    // Fail-closed regression for `u64::MAX` timestamp overflow (#8887).
    assert_eq!(
        CbsServerState::new(params, u64::MAX),
        Err(RtError::InvalidCbsParams)
    );
    assert_eq!(
        CbsServerState::new(params, u64::MAX - PERIOD_NS + 1),
        Err(RtError::InvalidCbsParams)
    );

    let mut overflow_srv = CbsServerState::new(params, u64::MAX - PERIOD_NS).unwrap();
    assert_eq!(overflow_srv.deadline_ns, u64::MAX);
    overflow_srv.on_job_arrival(u64::MAX);
    assert_eq!(overflow_srv.remaining_budget_ns, 0);
    assert!(overflow_srv.throttled);
    assert_eq!(overflow_srv.replenishments, 0);

    let throttled = overflow_srv.consume_and_check_throttle(RUNTIME_NS, u64::MAX);
    assert!(throttled);
    assert_eq!(overflow_srv.remaining_budget_ns, 0);
    assert_eq!(overflow_srv.replenishments, 0);

    // Periodic EDF/CBS execution strictly inside budget achieves 0% miss rate.
    let mut srv = CbsServerState::new(params, 0).unwrap();
    let exec_params = ExecCbsParams::new(RUNTIME_NS, PERIOD_NS).unwrap();
    assert_eq!(exec_params.utilization_ppm(), Ok(200_000));
    let mut exec_srv = ExecCbsState::new(exec_params, 0);

    let mut misses = 0usize;
    let mut latencies_ns = Vec::with_capacity(JOBS);
    for job in 0..JOBS {
        let now = (job as u64) * PERIOD_NS;
        let t0 = Instant::now();
        srv.on_job_arrival(now);
        let t = srv.consume_and_check_throttle(1_500_000, now + 1_500_000);
        exec_srv.on_arrival(now);
        let outcome = exec_srv.charge(1_500_000, now + 1_500_000);
        latencies_ns.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);

        if t || outcome.throttled {
            misses += 1;
        }
        let finish = now + 1_500_000;
        if finish > srv.deadline_ns {
            misses += 1;
        }
    }
    assert_eq!(misses, 0, "expected 0% deadline misses");

    let (p50, p95, p99, max) = summarize_ns(&mut latencies_ns);
    eprintln!(
        "rt_bench: cbs_edf jobs={JOBS} misses={misses} p50_ns={p50} p95_ns={p95} p99_ns={p99} max_ns={max}"
    );
}

#[test]
fn pip_transitive_inversion_ceiling_and_latency_bench() {
    const ITERS: usize = if cfg!(miri) { 4 } else { 1_024 };
    let base = [40u8, 120u8, 200u8, 0, 0, 0, 0, 0];
    let l0 = PipLockId(0);
    let l1 = PipLockId(1);
    let mut latencies_ns = Vec::with_capacity(ITERS);

    for _ in 0..ITERS {
        let mut pip = PipLockTable::<4, 8>::new();
        let mut eff = base;
        let t0 = Instant::now();
        assert_eq!(
            pip.try_lock(l1, 0, &base, &mut eff),
            Ok(PipAcquire::Acquired)
        );
        assert_eq!(
            pip.try_lock(l0, 1, &base, &mut eff),
            Ok(PipAcquire::Acquired)
        );
        assert_eq!(
            pip.try_lock(l1, 1, &base, &mut eff),
            Ok(PipAcquire::Contended { holder: 0 })
        );
        assert_eq!(
            pip.try_lock(l0, 0, &base, &mut eff),
            Err(PipError::Deadlock)
        );
        assert_eq!(
            pip.try_lock(l0, 2, &base, &mut eff),
            Ok(PipAcquire::Contended { holder: 1 })
        );
        assert!(eff[1] >= 200 && eff[0] >= 200);
        assert_eq!(pip.unlock(l0, 1, &base, &mut eff), Ok(Some(2)));
        assert_eq!(eff[1], 120);
        assert_eq!(eff[0], 120);
        assert_eq!(pip.unlock(l1, 0, &base, &mut eff), Ok(Some(1)));
        assert_eq!(eff[0], 40);
        assert!(pip.inversions_detected() >= 2);
        assert!(pip.boosts_applied() >= 3);
        latencies_ns.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
    }

    let (p50, p95, p99, max) = summarize_ns(&mut latencies_ns);
    eprintln!(
        "rt_bench: pip_chain iters={ITERS} p50_ns={p50} p95_ns={p95} p99_ns={p99} max_ns={max}"
    );
}

#[test]
fn memguard_aggregate_admission_and_noisy_neighbor_throttling() {
    const ITERS: usize = if cfg!(miri) { 4 } else { 512 };
    let safety = CoreBudget {
        budget: 400,
        regulated: false,
    };
    let noisy = CoreBudget {
        budget: 300,
        regulated: true,
    };
    let cfg = MemGuardConfig::new(10_000_000, 1_000, &[safety, noisy]).unwrap();
    let pmu = PmuSupport::Overflow { counter_bits: 48 };
    let mut safety_mon = CoreMonitor::arm(&cfg, 0, pmu, 0).unwrap();
    let mut noisy_mon = CoreMonitor::arm(&cfg, 1, pmu, 0).unwrap();
    let mut adm = AggregateAdmission::new(100_000);
    let mut latencies_ns = Vec::with_capacity(ITERS);

    assert_eq!(budget_rate_tx_per_sec(1, NS_PER_SEC + 1), Some(1));
    assert_eq!(budget_rate_tx_per_sec(3, 2_000_000_000), Some(2));
    assert_eq!(adm.try_admit(0, 400, 10_000_000, false), Ok(40_000));
    assert_eq!(adm.try_admit(1, 300, 10_000_000, true), Ok(70_000));
    assert_eq!(
        adm.try_admit(2, 400, 10_000_000, true),
        Err(RtError::BandwidthExceeded)
    );

    for i in 0..ITERS {
        let base_ns = (i as u64) * 10_000_000;
        let t0 = Instant::now();
        let n_start = noisy_mon.programmed();
        let s_start = safety_mon.programmed();
        assert_eq!(noisy_mon.overflow(n_start + 10), Regulation::Throttled);
        assert!(!noisy_mon.may_dispatch_best_effort());
        assert_eq!(safety_mon.overflow(s_start + 450), Regulation::Overrun);
        assert!(safety_mon.may_dispatch_best_effort());
        let next_ns = base_ns + 10_000_000;
        assert!(noisy_mon.tick(next_ns, n_start + 10).is_some());
        assert!(noisy_mon.may_dispatch_best_effort());
        safety_mon.tick(next_ns, s_start + 450);
        latencies_ns.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
    }

    assert_eq!(noisy_mon.stats().throttles, ITERS as u64);
    assert_eq!(safety_mon.stats().throttles, 0);
    assert_eq!(safety_mon.stats().overruns, ITERS as u64);
    assert!(adm.is_valid());
    adm.release(1);
    assert_eq!(adm.active_cores(), 1);
    assert_eq!(adm.total_reserved_rate(), 40_000);

    let (p50, p95, p99, max) = summarize_ns(&mut latencies_ns);
    eprintln!(
        "rt_bench: memguard_throttle iters={ITERS} p50_ns={p50} p95_ns={p95} p99_ns={p99} max_ns={max}"
    );
}

#[test]
fn edf_dispatch_jitter_and_latency_bench() {
    const ITERS: usize = if cfg!(miri) { 4 } else { 2_048 };
    let mut cands = [DispatchCandidate {
        ready: true,
        throttled: false,
        effective_priority: 100,
        cbs_deadline_ns: 100_000,
        deadline_ns: 200_000,
    }; 32];
    for (i, c) in cands.iter_mut().enumerate() {
        c.throttled = i.is_multiple_of(5);
        c.ready = !i.is_multiple_of(7);
        c.effective_priority = 80 + ((i % 4) as u8) * 10;
        c.cbs_deadline_ns = 10_000 + ((31 - i) as u64) * 500;
        c.deadline_ns = c.cbs_deadline_ns + 1_000;
    }

    let mut latencies_ns = Vec::with_capacity(ITERS);
    for iter in 0..ITERS {
        let idx = iter % 32;
        cands[idx].cbs_deadline_ns = cands[idx].cbs_deadline_ns.wrapping_add(13);
        let t0 = Instant::now();
        let picked = select_next_ready_index(&cands).expect("eligible candidate must exist");
        latencies_ns.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
        let p = cands[picked];
        assert!(p.ready && !p.throttled);
        black_box(picked);
    }

    let (p50, p95, p99, max) = summarize_ns(&mut latencies_ns);
    eprintln!(
        "rt_bench: edf_dispatch iters={ITERS} p50_ns={p50} p95_ns={p95} p99_ns={p99} max_ns={max}"
    );
}
