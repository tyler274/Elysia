# `flock`

Pure-safe no_std BSD flock(2) opcode decoding and per-inode lock state machine

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/flock`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p flock
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
