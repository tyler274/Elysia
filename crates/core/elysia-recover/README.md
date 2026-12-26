# `elysia-recover`

Pure-safe no_std RT-M6 SEGV recovery SDK, FaultReport ABI, and VMA_CHECKPOINT_COW rollback model for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/elysia-recover`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/abi.rs`
- `src/cow.rs`
- `src/flight_recorder.rs`
- `src/kani_proofs.rs`
- `src/partition_reset.rs`
- `src/scope.rs`

## Build & Test

```sh
cargo test -p elysia-recover
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
