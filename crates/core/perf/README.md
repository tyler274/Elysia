# `perf`

Pure-safe AMD Zen 5 PMU/IBS/PQM, Linux perf_event_open ABI, SPSC sample ring, and log2 latency histograms

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/perf`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/abi.rs`
- `src/hist.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/pmu.rs`
- `src/proptest_tests.rs`
- `src/ring.rs`

## Build & Test

```sh
cargo test -p perf
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
