//! Zen 5 `--release` microbenchmark for `stat` with p50/p95/p99 and allocation counts.
//! Run: `cargo +1.100.1 test --locked --release -p stat --test perf_bench -- --ignored --nocapture`

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use stat::{StatXMask, effective_frsize, statx_mode_for_mask};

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
fn bench_stat_masks() {
    let masks = [
        StatXMask::empty(),
        StatXMask::STATX_TYPE,
        StatXMask::STATX_MODE,
        StatXMask::STATX_TYPE | StatXMask::STATX_MODE,
        StatXMask::STATX_BASIC_STATS,
        StatXMask::STATX_ALL,
    ];
    bench_p("stat_mode_for_mask_100k", 100, 1_000, || {
        for &m in &masks {
            black_box(statx_mode_for_mask(
                black_box(m),
                black_box(0o100_000),
                black_box(0o644),
            ));
        }
    });
    bench_p("stat_effective_frsize_100k", 100, 1_000, || {
        for &fs in &[0u64, 512, 0, 4096, 16384, 0, 65536, 0] {
            black_box(effective_frsize(black_box(4096), black_box(fs)));
        }
    });
}
