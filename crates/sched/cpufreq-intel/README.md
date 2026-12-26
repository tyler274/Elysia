# `cpufreq-intel`

Pure-safe no_std Intel HWP, ITMT, Thread Director HFI parser, thermal APIC IRQ, and lock-free double-buffered snapshot primitives for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/cpufreq-intel`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/hfi.rs`
- `src/hwp.rs`
- `src/itmt.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/snapshot.rs`
- `src/thermal.rs`

## Build & Test

```sh
cargo test -p cpufreq-intel
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
