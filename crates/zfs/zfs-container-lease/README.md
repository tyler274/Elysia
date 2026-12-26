# `zfs-container-lease`

Pure-safe no_std delegated Elysia-ZFS container storage driver and crash-safe DatasetLease ephemeral auto-reaper

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/zfs/zfs-container-lease`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/delegation.rs`
- `src/kani_proofs.rs`
- `src/lease.rs`
- `src/lease_fsm.rs`
- `src/loom_tests.rs`
- `src/storage.rs`

## Build & Test

```sh
cargo test -p zfs-container-lease
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
