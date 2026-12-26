# `ttd`

Pure-safe no_std elysia-wire COBS/CRC32 framing, GDB RSP reverse-debug codec, and .elysiatrace WriteIndex for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/ttd`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/gdb_rsp.rs`
- `src/kani_proofs.rs`
- `src/proptest_tests.rs`
- `src/trace.rs`
- `src/wire.rs`

## Build & Test

```sh
cargo test -p ttd
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
