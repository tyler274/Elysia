# `fd-table`

Pure-safe no_std POSIX file-descriptor table and generation-tagged reservation guards

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/fd-table`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/kani_proofs.rs`
- `src/reservation.rs`

## Build & Test

```sh
cargo test -p fd-table
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
