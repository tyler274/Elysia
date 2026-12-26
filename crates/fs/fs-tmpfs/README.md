# `fs-tmpfs`

In-memory temporary filesystem (tmpfs) built on vfs and memory

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/fs-tmpfs`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/vfs_policy.rs`

## Build & Test

```sh
cargo test -p fs-tmpfs
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
