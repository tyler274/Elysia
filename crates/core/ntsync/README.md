# `ntsync`

Pure-safe no_std NT synchronization object semantics (Linux ntsync uAPI): mutex, semaphore, events, wait-any and wait-all

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/ntsync`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/conformance_tests.rs`
- `src/device.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/model_tests.rs`
- `src/object.rs`
- `src/tests.rs`
- `src/uapi.rs`

## Build & Test

```sh
cargo test -p ntsync
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
