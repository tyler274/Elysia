# `caps`

Pure-safe POSIX capability syscall ABI constants, version decoding, and 64-bit capability word split/join helpers (`capget(2)` / `capset(2)`).

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/security/caps`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p caps
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
