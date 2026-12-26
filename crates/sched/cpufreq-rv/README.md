# `cpufreq-rv`

Pure-safe no_std RISC-V RPMI mailbox codec, DT capacity-dmips-mhz normalizer, and Sstc FIE for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/cpufreq-rv`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/dt_capacity.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/rpmi.rs`
- `src/sstc_fie.rs`

## Build & Test

```sh
cargo test -p cpufreq-rv
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
