# `cpufreq`

Pure-safe no_std cpufreq governors (schedutil, PELT, FIE, uclamp, EPP, performance, powersave, conservative, userspace) and Linux v7.4 steal_governor state machines

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/cpufreq`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/governors.rs`
- `src/kani_proofs.rs`
- `src/pelt.rs`
- `src/power_cat/`
- `src/schedutil_unified.rs`
- `src/uclamp.rs`
- `src/uclamp_sysfs.rs`

## Build & Test

```sh
cargo test -p cpufreq
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
