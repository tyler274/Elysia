# `sync`

Async-aware spinlocks, mutexes, rwlocks, condvars, channels, and per-CPU storage

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/sync`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/condvar.rs`
- `src/early_init.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/mpsc.rs`
- `src/mutex.rs`
- `src/once_lock.rs`
- `src/per_cpu.rs`
- `src/proptest_tests.rs`
- `src/rwlock.rs`
- `src/smp_cores.rs`
- `src/spinlock.rs`

## Build & Test

```sh
cargo test -p sync
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
