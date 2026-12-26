# `drm-msm`

Pure-safe no_std Elysia Qualcomm Adreno DRM driver model (A6xx/A7xx, GET_PARAM/GEM_NEW/GEM_SUBMIT, GMU HFI queue, DPU display pipeline)

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/drm-msm`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/kani_proofs.rs`

## Build & Test

```sh
cargo test -p drm-msm
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
