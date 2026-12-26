# `elysia-zfs-simd`

Runtime-dispatched Zen 5 AVX-512F / SHA-NI / VAES+VPCLMULQDQ hardware acceleration for elysia-zfs

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/zfs/elysia-zfs-simd`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/aes_gcm.rs`
- `src/blake3.rs`
- `src/cpuid.rs`
- `src/fletcher4.rs`
- `src/fpu_guard.rs`
- `src/sha256.rs`
- `src/verify.rs`

## Build & Test

```sh
cargo test -p elysia-zfs-simd
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
