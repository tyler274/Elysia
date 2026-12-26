# `iov`

Pure-safe scatter/gather `iovec` count, byte-size, and total-length checks (`readv`/`writev`/`preadv2`/`pwritev2`).

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/iov`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p iov
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
