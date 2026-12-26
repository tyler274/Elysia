# `futex`

Pure-safe no_std Linux futex and futex2 opcode decoding, flag validation, and deadline classification

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/futex`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/waitv.rs`

## Build & Test

```sh
cargo test -p futex
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
