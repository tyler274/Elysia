# `rt`

Pure-safe no_std INTEGRITY time-partition scheduler, EDF/CBS admission control, and fault-recovery state machine for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/rt`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/arinc653.rs`
- `src/cache_partition.rs`
- `src/cbs.rs`
- `src/fault_policy.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/memguard.rs`
- `src/multicore.rs`
- `src/partition.rs`
- `src/proptest_tests.rs`
- `src/redteam_wcet/`
- `src/rt_asym_lock.rs`

## Build & Test

```sh
cargo test -p rt
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
