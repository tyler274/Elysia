# `elysia-core`

Core error, CPU, device descriptor, and Pod abstractions for elysia-lib

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/elysia-core`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, Library crate

## Modules

- `src/driver.rs`
- `src/error.rs`
- `src/path.rs`
- `src/pathbuf.rs`
- `src/pod.rs`

## Build & Test

```sh
cargo test -p elysia-core
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
