# `sched-policy`

Pure-safe no_std RT/EDF preemption, CBS throttle merging, and refill scheduling policy

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/sched-policy`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/uclamp.rs`

## Build & Test

```sh
cargo test -p sched-policy
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
