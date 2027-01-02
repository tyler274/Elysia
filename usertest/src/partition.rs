use crate::register_test;
use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

fn percentile(samples: &mut [u64], pct_num: usize, pct_den: usize) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let idx = samples.len().saturating_mul(pct_num) / pct_den;
    samples[idx.min(samples.len() - 1)]
}

fn parse_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(key))
}

fn test_partition_kdebug_live_invariants() {
    let kdebug = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
    assert!(
        kdebug.contains("partitions: count="),
        "missing partition health section in /proc/kdebug:\n{kdebug}"
    );
    let mut saw_root = false;
    let mut part_count = 0usize;
    for line in kdebug.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("part[") {
            continue;
        }
        part_count += 1;
        if trimmed.starts_with("part[0] name=kernel-root") {
            saw_root = true;
        }
        let heap = parse_field(trimmed, "heap=")
            .unwrap_or_else(|| panic!("missing heap= in partition row: {trimmed}"));
        let (live_s, max_s) = heap
            .split_once('/')
            .unwrap_or_else(|| panic!("malformed heap= in partition row: {trimmed}"));
        let live: usize = live_s.parse().expect("parse live heap bytes");
        let max: usize = max_s.parse().expect("parse max heap bytes");
        assert!(
            live <= max,
            "partition quota invariant violated: {live} > {max} in {trimmed}"
        );
        for key in [
            "checkpoint_rejections=",
            "rt_quarantined=",
            "rt_faults=",
            "rt_budget=",
            "cbs_repl=",
            "cbs_throttled=",
        ] {
            assert!(
                parse_field(trimmed, key).is_some(),
                "missing {key} in partition row: {trimmed}"
            );
        }
    }
    assert!(
        saw_root,
        "missing kernel-root partition entry in /proc/kdebug"
    );
    #[cfg(target_arch = "x86_64")]
    assert!(
        kdebug.contains("qos: vendor=") && kdebug.contains("pqe="),
        "missing x86_64 CPU QoS line in /proc/kdebug:\n{kdebug}"
    );
    println!("[bench][partition] kdebug_live_invariants: count={part_count} quota_ok=true");
}

register_test!(test_partition_kdebug_live_invariants);

fn test_partition_kdebug_snapshot_latency_bench() {
    const ROUNDS: usize = 16;
    let mut samples_us = [0u64; ROUNDS];
    let done = Arc::new(AtomicBool::new(false));
    let reader_done = Arc::clone(&done);
    let reader_reads = Arc::new(AtomicU64::new(0));
    let reader_counter = Arc::clone(&reader_reads);

    let peer = thread::spawn(move || {
        while !reader_done.load(Ordering::Relaxed) {
            if let Ok(s) = fs::read_to_string("/proc/kdebug")
                && s.contains("partitions: count=")
            {
                reader_counter.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    for slot in &mut samples_us {
        let t0 = Instant::now();
        let text = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
        assert!(text.contains("partitions: count="));
        *slot = t0.elapsed().as_micros() as u64;
    }
    done.store(true, Ordering::Relaxed);
    peer.join().expect("join kdebug peer thread");

    let p50 = percentile(&mut samples_us, 50, 100);
    let p95 = percentile(&mut samples_us, 95, 100);
    let p99 = percentile(&mut samples_us, 99, 100);
    let max = percentile(&mut samples_us, 100, 100);
    let peer_ok = reader_reads.load(Ordering::Relaxed);
    println!(
        "[bench][partition] kdebug_snapshot_us: rounds={ROUNDS} peer_reads={peer_ok} p50={p50} p95={p95} p99={p99} max={max}"
    );
}

register_test!(test_partition_kdebug_snapshot_latency_bench);

fn test_partition_noisy_neighbor_isolation_bench() {
    const ITERS: usize = 20;
    const TARGET_SLEEP: Duration = Duration::from_millis(2);
    const TARGET_US: u64 = 2_000;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let noisy_iters = Arc::new(AtomicU64::new(0));
    let worker_iters = Arc::clone(&noisy_iters);

    let noisy = thread::spawn(move || {
        let mut acc: u64 = 0;
        while !stop_worker.load(Ordering::Relaxed) {
            acc = acc.wrapping_add(1);
            core::hint::black_box(acc);
        }
        worker_iters.store(acc, Ordering::Relaxed);
    });

    let mut jitter_us = [0u64; ITERS];
    for slot in &mut jitter_us {
        let t0 = Instant::now();
        thread::sleep(TARGET_SLEEP);
        let elapsed_us = t0.elapsed().as_micros() as u64;
        *slot = elapsed_us.saturating_sub(TARGET_US);
    }
    stop.store(true, Ordering::Relaxed);
    noisy.join().expect("join noisy neighbor thread");

    let p50 = percentile(&mut jitter_us, 50, 100);
    let p95 = percentile(&mut jitter_us, 95, 100);
    let p99 = percentile(&mut jitter_us, 99, 100);
    let max = percentile(&mut jitter_us, 100, 100);
    let spin_iters = noisy_iters.load(Ordering::Relaxed);
    println!(
        "[bench][partition] noisy_neighbor_jitter_us: iters={ITERS} spin={spin_iters} p50={p50} p95={p95} p99={p99} max={max}"
    );
}

register_test!(test_partition_noisy_neighbor_isolation_bench);
