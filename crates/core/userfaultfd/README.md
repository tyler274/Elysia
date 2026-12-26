# `userfaultfd`

Pure-safe Linux userfaultfd ABI constants, range tracking, event queue, and validation

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/userfaultfd`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/mpk_recover.rs`

## Build & Test

```sh
cargo test -p userfaultfd
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
