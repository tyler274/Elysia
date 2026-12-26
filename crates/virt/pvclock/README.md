# `pvclock`

Pure-safe no_std KVM pvclock TSC frequency calibration arithmetic and sanity bounds

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/virt/pvclock`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p pvclock
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
