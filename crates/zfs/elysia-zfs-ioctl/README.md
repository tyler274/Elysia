# `elysia-zfs-ioctl`

Pure-safe no_std /dev/zfs ioctl and DRR send-stream ABI envelopes

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/zfs/elysia-zfs-ioctl`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/drr.rs`
- `src/kani_proofs.rs`
- `src/pool_vdev.rs`
- `src/proptest_tests.rs`

## Build & Test

```sh
cargo test -p elysia-zfs-ioctl
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
