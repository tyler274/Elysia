# `statfs-abi`

Pure-safe Linux `asm-generic/statfs.h` 64-bit ABI layout constants and `f_frsize`/`f_fsid` normalization helpers (`statfs(2)` / `fstatfs(2)`).

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/statfs-abi`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p statfs-abi
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
