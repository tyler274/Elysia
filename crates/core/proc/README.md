# `proc`

Process identity (UID/GID) and Linux-compatible capability sets

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/proc`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/caps.rs`
- `src/ids.rs`

## Build & Test

```sh
cargo test -p proc
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
