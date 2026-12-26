# `drm-intel`

Pure-safe no_std Elysia Intel Xe DRM driver model (Gen12-Xe2, GuC submission ring, VM_BIND, EXEC_QUEUE, GGTT/PPGTT, display pipe)

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/drm-intel`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/kani_proofs.rs`

## Build & Test

```sh
cargo test -p drm-intel
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
