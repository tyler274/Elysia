# `cpu`

CPU feature masks, FPU/XSAVE state invariants, and fault recovery tables

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/cpu`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/arm64_sigframe.rs`
- `src/cpu_features.rs`
- `src/fault_recovery.rs`
- `src/fpu_state.rs`
- `src/partition.rs`
- `src/pkru.rs`
- `src/proptest_tests.rs`

## Build & Test

```sh
cargo test -p cpu
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
