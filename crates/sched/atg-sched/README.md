# `atg-sched`

Pure-safe no_std ATG-assisted asymmetric scheduler and governor integration for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/atg-sched`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/eval.rs`
- `src/governor.rs`
- `src/kani_proofs.rs`
- `src/placement.rs`
- `src/pricing.rs`

## Build & Test

```sh
cargo test -p atg-sched
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
