//! Zen 5 `--release` microbenchmark for `proc-dir` with p50/p95/p99 and allocation counts.
//! Run: `cargo +1.100.1 test --locked --release -p proc-dir --test perf_bench -- --ignored --nocapture`

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use proc_dir::{PROC_STATIC_ENTRIES, format_pid_decimal, parse_proc_root_entry_bytes};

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
    // Warmup.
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
fn bench_proc_dir() {
    let pids: [&[u8]; 8] = [
        b"1",
        b"42",
        b"420",
        b"1337",
        b"65535",
        b"123456",
        b"2147483647",
        b"999999999999",
    ];
    bench_p("proc_dir_parse_pid_100k", 100, 1_000, || {
        for &p in &pids {
            black_box(parse_proc_root_entry_bytes(black_box(p)));
        }
    });
    bench_p("proc_dir_parse_static_100k", 100, 1_000, || {
        for &s in PROC_STATIC_ENTRIES {
            black_box(parse_proc_root_entry_bytes(black_box(s.as_bytes())));
        }
    });
    bench_p("proc_dir_format_pid_std_100k", 100, 1_000, || {
        for pid in [1i32, 42, 420, 1337, 65535, 123456, i32::MAX] {
            let s = pid.to_string();
            black_box(s.as_bytes());
        }
    });
    bench_p("proc_dir_format_pid_zero_alloc_100k", 100, 1_000, || {
        let mut buf = [0u8; 11];
        for pid in [1i32, 42, 420, 1337, 65535, 123456, i32::MAX] {
            let s = format_pid_decimal(black_box(pid), &mut buf).unwrap();
            black_box(s);
        }
    });
}
