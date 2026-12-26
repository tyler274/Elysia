# `vfs`

Architecture-independent VFS traits, paths, attributes, stats, and block I/O helpers

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/vfs`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/attr.rs`
- `src/blk/`
- `src/casefold.rs`
- `src/kani_proofs.rs`
- `src/path.rs`
- `src/pathbuf.rs`
- `src/stats.rs`

## Build & Test

```sh
cargo test -p vfs
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
