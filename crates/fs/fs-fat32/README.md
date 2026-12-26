# `fs-fat32`

FAT32 filesystem driver built on vfs

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/fs-fat32`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/bpb.rs`
- `src/dir.rs`
- `src/fat.rs`
- `src/file.rs`
- `src/reader.rs`

## Build & Test

```sh
cargo test -p fs-fat32
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
