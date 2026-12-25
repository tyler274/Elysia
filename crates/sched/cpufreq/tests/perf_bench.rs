//! Zen 5 `--release` microbenchmark for `cpufreq` with p50/p95/p99 and allocation counts.
//! Run: `cargo +1.100.1 test --locked --release -p cpufreq --test perf_bench -- --ignored --nocapture`

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use cpufreq::{
    FreqRelation, GovernorKind, PolicyLimits, UclampRange, decay_load, resolve_freq,
    resolve_pstate_khz,
};

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn bench_p(name: &str, batches: usize, iters_per_batch: usize, mut f: impl FnMut()) {
    for _ in 0..iters_per_batch {
        f();
    }
    let mut samples = Vec::with_capacity(batches);
    let a0 = ALLOC_COUNT.load(Ordering::Relaxed);
    let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
    for _ in 0..batches {
        let t0 = Instant::now();
        for _ in 0..iters_per_batch {
            f();
        }
        samples.push(t0.elapsed().as_nanos());
    }
    let allocs = ALLOC_COUNT.load(Ordering::Relaxed) - a0;
    let bytes = ALLOC_BYTES.load(Ordering::Relaxed) - b0;
    samples.sort_unstable();
    let p50 = samples[samples.len() / 2];
    let p95 = samples[(samples.len() * 95) / 100];
    let p99 = samples[(samples.len() * 99) / 100];
    println!(
        "{name}: iters={} p50={}ns p95={}ns p99={}ns allocs={allocs} alloc_bytes={bytes}",
        batches * iters_per_batch,
        p50,
        p95,
        p99
    );
}

#[test]
#[ignore = "Zen 5 performance benchmark; run explicitly in --release"]
fn bench_cpufreq() {
    let table: [u32; 16] = [
        400_000, 800_000, 1_100_000, 1_400_000, 1_700_000, 2_000_000, 2_300_000, 2_600_000,
        2_900_000, 3_200_000, 3_500_000, 3_900_000, 4_300_000, 4_800_000, 5_300_000, 5_700_000,
    ];
    let limits = PolicyLimits::new(800_000, 5_300_000).expect("limits");
    let targets = [
        300_000u32, 950_000, 1_650_000, 2_450_000, 3_350_000, 4_400_000, 5_200_000, 6_000_000,
    ];

    bench_p("cpufreq_pstate_linear_baseline_100k", 100, 1_000, || {
        for &t in &targets {
            let clamped = resolve_freq(black_box(t), limits, FreqRelation::Closest).unwrap();
            let found = black_box(&table)
                .iter()
                .copied()
                .find(|&f| f >= clamped)
                .unwrap_or(limits.max_khz);
            black_box(found);
        }
    });

    bench_p("cpufreq_pstate_bsearch_100k", 100, 1_000, || {
        for &t in &targets {
            let found =
                resolve_pstate_khz(black_box(&table), black_box(t), limits, FreqRelation::Low)
                    .unwrap();
            black_box(found);
        }
    });

    let table64: [u32; 64] = core::array::from_fn(|i| 400_000 + (i as u32) * 85_000);
    bench_p("cpufreq_pstate_linear_64_100k", 100, 1_000, || {
        for &t in &targets {
            let clamped = resolve_freq(black_box(t), limits, FreqRelation::Closest).unwrap();
            let found = black_box(&table64)
                .iter()
                .copied()
                .find(|&f| f >= clamped)
                .unwrap_or(limits.max_khz);
            black_box(found);
        }
    });

    bench_p("cpufreq_pstate_bsearch_64_100k", 100, 1_000, || {
        for &t in &targets {
            let found =
                resolve_pstate_khz(black_box(&table64), black_box(t), limits, FreqRelation::Low)
                    .unwrap();
            black_box(found);
        }
    });

    bench_p("cpufreq_uclamp_bucket_id_100k", 100, 1_000, || {
        for v in (0..=1024u32).step_by(64) {
            black_box(UclampRange::bucket_id(black_box(v)));
        }
    });

    bench_p("cpufreq_decay_load_100k", 100, 1_000, || {
        for n in [0u64, 1, 7, 15, 31, 32, 63, 128] {
            black_box(decay_load(black_box(47_742), black_box(n)));
        }
    });

    bench_p("cpufreq_parse_gov_name_100k", 100, 1_000, || {
        for name in [
            "schedutil",
            "performance",
            "powersave",
            "conservative",
            "userspace",
            "bogus",
        ] {
            black_box(GovernorKind::parse_name(black_box(name)).ok());
        }
    });
}
