//! Zero-`unsafe` real-time guarantee checks and jitter benchmarks (`DAB-3762`):
//! 1. Live `/proc/kdebug` MemGuard & CBS telemetry validation
//! 2. Periodic `Instant`/`thread::sleep` wakeup jitter (`p50`/`p99`/`p99.9`/`max` us)
//! 3. Bounded 3-thread contended handoff latency ceiling
//! 4. Periodic wakeup jitter under a concurrent noisy-neighbor busy thread
//!
//! Direct `SYS_sched_setattr(SCHED_DEADLINE)` and `SYS_futex(FUTEX_LOCK_PI)`
//! usertest probes stay deferred until safe `pub(crate)` wrappers land in
//! `usertest/src/sys.rs` (Lane `56J`) so `formal/unsafe-ratchet.json` is never
//! raised.

use crate::register_test;
use std::{
    fs,
    hint::black_box,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(key))
}

fn sleep_until(target: Instant) {
    let now = Instant::now();
    if let Some(remaining) = target.checked_duration_since(now)
        && !remaining.is_zero()
    {
        thread::sleep(remaining);
    }
}

fn duration_us(d: Duration) -> u64 {
    (d.as_nanos().min(u128::from(u64::MAX)) as u64) / 1_000
}

fn percentile_sorted(sorted: &[u64], num: usize, den: usize) -> u64 {
    assert!(!sorted.is_empty());
    let rank = (sorted.len() * num).div_ceil(den);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn summarize_us(samples: &mut [u64]) -> (u64, u64, u64, u64, u64) {
    samples.sort_unstable();
    let min_us = samples[0];
    let p50_us = percentile_sorted(samples, 50, 100);
    let p99_us = percentile_sorted(samples, 99, 100);
    let p99_9_us = percentile_sorted(samples, 999, 1000);
    let max_us = samples[samples.len() - 1];
    (min_us, p50_us, p99_us, p99_9_us, max_us)
}

fn test_rt_kdebug_memguard_and_cbs_telemetry() {
    let Ok(kdebug) = fs::read_to_string("/proc/kdebug") else {
        println!("rt_guarantees: kdebug=/proc/kdebug unavailable (skipped)");
        return;
    };

    let mg_hdr = kdebug
        .lines()
        .find(|l| l.starts_with("memguard: "))
        .expect("missing memguard header in /proc/kdebug");
    let availability = field(mg_hdr, "availability=").expect("missing availability=");
    let provenance = field(mg_hdr, "provenance=").expect("missing provenance=");
    let reserved: u64 = field(mg_hdr, "agg_reserved_tx_s=")
        .expect("missing agg_reserved_tx_s=")
        .parse()
        .expect("parse agg_reserved_tx_s");
    let ceiling: u64 = field(mg_hdr, "agg_ceiling_tx_s=")
        .expect("missing agg_ceiling_tx_s=")
        .parse()
        .expect("parse agg_ceiling_tx_s");

    assert!(
        matches!(availability, "unavailable" | "count_only" | "overflow"),
        "unexpected availability: {availability}"
    );
    assert!(
        matches!(provenance, "bare_metal" | "guest" | "unknown"),
        "unexpected provenance: {provenance}"
    );
    assert!(ceiling > 0, "agg_ceiling_tx_s must be positive");
    assert!(
        reserved <= ceiling,
        "MemGuard aggregate reservation exceeded ceiling: {reserved} > {ceiling}"
    );

    let mg0 = kdebug
        .lines()
        .map(str::trim_start)
        .find(|l| l.starts_with("mg[0] "))
        .expect("missing mg[0] line in /proc/kdebug");
    let mg0_mode = field(mg0, "mode=").expect("missing mg[0] mode=");
    assert!(
        matches!(mg0_mode, "off" | "monitor" | "regulated"),
        "unexpected mg[0] mode: {mg0_mode}"
    );

    let mut partitions_seen = 0usize;
    let mut cbs_repl_total = 0u64;
    let mut cbs_throttled_count = 0usize;
    for line in kdebug.lines().map(str::trim_start) {
        if line.starts_with("part[") {
            let _budget: u64 = field(line, "rt_budget=")
                .expect("missing rt_budget=")
                .parse()
                .expect("parse rt_budget");
            let repl: u64 = field(line, "cbs_repl=")
                .expect("missing cbs_repl=")
                .parse()
                .expect("parse cbs_repl");
            let throttled: bool = field(line, "cbs_throttled=")
                .expect("missing cbs_throttled=")
                .parse()
                .expect("parse cbs_throttled");
            cbs_repl_total = cbs_repl_total.saturating_add(repl);
            if throttled {
                cbs_throttled_count += 1;
            }
            partitions_seen += 1;
        }
    }

    println!(
        "rt_guarantees: kdebug availability={availability} provenance={provenance} mg0_mode={mg0_mode} agg_reserved_tx_s={reserved} agg_ceiling_tx_s={ceiling} partitions={partitions_seen} cbs_repl_total={cbs_repl_total} cbs_throttled={cbs_throttled_count}"
    );
}

register_test!(test_rt_kdebug_memguard_and_cbs_telemetry);

fn test_rt_periodic_wakeup_jitter_bench() {
    const SAMPLES: usize = 128;
    const PERIOD_US: u64 = 2_000;

    let period = Duration::from_micros(PERIOD_US);
    let mut jitter_us = Vec::with_capacity(SAMPLES);
    let mut overruns = 0u64;
    let mut next_target = Instant::now() + period;

    for _ in 0..SAMPLES {
        sleep_until(next_target);
        let actual = Instant::now();
        let err = actual
            .checked_duration_since(next_target)
            .unwrap_or(Duration::ZERO);
        jitter_us.push(duration_us(err));
        if err >= period {
            overruns += 1;
            next_target = actual + period;
        } else {
            next_target += period;
        }
    }

    let (min_us, p50_us, p99_us, p99_9_us, max_us) = summarize_us(&mut jitter_us);
    println!(
        "rt_guarantees: wakeup_jitter samples={SAMPLES} period_us={PERIOD_US} min_us={min_us} p50_us={p50_us} p99_us={p99_us} p99_9_us={p99_9_us} max_us={max_us} overruns={overruns}"
    );
    assert_eq!(jitter_us.len(), SAMPLES);
    assert!(
        p50_us < 100_000,
        "median wakeup jitter too high: {p50_us} us"
    );
}

register_test!(test_rt_periodic_wakeup_jitter_bench);

fn test_rt_contended_thread_wakeup_ceiling() {
    const ROUNDS: usize = 64;
    const CEILING_US: u64 = 2_000_000;

    let start_barrier = Arc::new(Barrier::new(3));
    let stop_spinner = Arc::new(AtomicBool::new(false));
    let shared_lock = Arc::new(Mutex::new(0u64));
    let spinner_iters = Arc::new(AtomicU64::new(0));

    let spinner = {
        let stop_spinner = Arc::clone(&stop_spinner);
        let spinner_iters = Arc::clone(&spinner_iters);
        let start_barrier = Arc::clone(&start_barrier);
        thread::spawn(move || {
            start_barrier.wait();
            let mut iters = 0u64;
            while !stop_spinner.load(Ordering::Acquire) {
                black_box(iters);
                iters = iters.wrapping_add(1);
                if iters.is_multiple_of(32_768) {
                    thread::yield_now();
                }
            }
            spinner_iters.store(iters, Ordering::Release);
        })
    };

    let holder = {
        let shared_lock = Arc::clone(&shared_lock);
        let start_barrier = Arc::clone(&start_barrier);
        thread::spawn(move || {
            start_barrier.wait();
            for round in 0..ROUNDS {
                let mut guard = shared_lock.lock().expect("holder mutex poisoned");
                *guard = round as u64;
                let mut acc = 1u64;
                for i in 0..2_000u64 {
                    acc = acc.wrapping_add(i);
                }
                black_box(acc);
                drop(guard);
                thread::yield_now();
            }
        })
    };

    start_barrier.wait();
    let mut handoff_us = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let guard = shared_lock.lock().expect("waiter mutex poisoned");
        let wait_us = duration_us(t0.elapsed());
        black_box(*guard);
        drop(guard);
        assert!(
            wait_us <= CEILING_US,
            "contended handoff exceeded ceiling: {wait_us} us > {CEILING_US} us"
        );
        handoff_us.push(wait_us);
        thread::yield_now();
    }

    stop_spinner.store(true, Ordering::Release);
    holder.join().expect("holder panicked");
    spinner.join().expect("spinner panicked");

    let (min_us, p50_us, p99_us, p99_9_us, max_us) = summarize_us(&mut handoff_us);
    let spin_iters = spinner_iters.load(Ordering::Acquire);
    println!(
        "rt_guarantees: contended_handoff rounds={ROUNDS} min_us={min_us} p50_us={p50_us} p99_us={p99_us} p99_9_us={p99_9_us} max_us={max_us} ceiling_us={CEILING_US} spinner_iters={spin_iters}"
    );
}

register_test!(test_rt_contended_thread_wakeup_ceiling);

fn test_rt_multi_core_noisy_neighbor_jitter_bench() {
    const SAMPLES: usize = 64;
    const PERIOD_US: u64 = 2_000;

    let stop = Arc::new(AtomicBool::new(false));
    let neighbor_iters = Arc::new(AtomicU64::new(0));
    let neighbor = {
        let stop = Arc::clone(&stop);
        let neighbor_iters = Arc::clone(&neighbor_iters);
        thread::spawn(move || {
            let mut acc = 0x9e37_79b9_7f4a_7c15u64;
            let mut iters = 0u64;
            while !stop.load(Ordering::Acquire) {
                for _ in 0..1_024 {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                iters = iters.saturating_add(1_024);
                if iters.is_multiple_of(65_536) {
                    thread::yield_now();
                }
            }
            black_box(acc);
            neighbor_iters.store(iters, Ordering::Release);
        })
    };

    let period = Duration::from_micros(PERIOD_US);
    let mut jitter_us = Vec::with_capacity(SAMPLES);
    let mut next_target = Instant::now() + period;

    for _ in 0..SAMPLES {
        sleep_until(next_target);
        let actual = Instant::now();
        let err = actual
            .checked_duration_since(next_target)
            .unwrap_or(Duration::ZERO);
        jitter_us.push(duration_us(err));
        next_target = if err >= period {
            actual + period
        } else {
            next_target + period
        };
    }

    stop.store(true, Ordering::Release);
    neighbor.join().expect("noisy neighbor panicked");

    let (min_us, p50_us, p99_us, p99_9_us, max_us) = summarize_us(&mut jitter_us);
    let n_iters = neighbor_iters.load(Ordering::Acquire);
    assert!(n_iters > 0, "expected noisy neighbor progress");
    assert!(
        p50_us < 100_000,
        "noisy-neighbor median jitter too high: {p50_us} us"
    );
    println!(
        "rt_guarantees: noisy_neighbor_jitter samples={SAMPLES} period_us={PERIOD_US} min_us={min_us} p50_us={p50_us} p99_us={p99_us} p99_9_us={p99_9_us} max_us={max_us} neighbor_iters={n_iters}"
    );
}

register_test!(test_rt_multi_core_noisy_neighbor_jitter_bench);
