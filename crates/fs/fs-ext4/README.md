# `fs-ext4`

ext4 filesystem driver built on vfs and ext4plus

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/fs-ext4`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/cache.rs`
- `src/disk.rs`
- `src/extent.rs`
- `src/tests.rs`

## Build & Test

```sh
cargo test -p fs-ext4
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
