# `media`

Pure-safe no_std Cyrene audio and video stack cores: UAC1/UAC2, iso PCM ring, Intel HDA, UVC 1.5, and v4l2loopback

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/media`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/cyrene_av/`
- `src/hda.rs`
- `src/iso_ring.rs`
- `src/kani_proofs.rs`
- `src/loopback.rs`
- `src/uac.rs`
- `src/uapi.rs`
- `src/uvc.rs`

## Build & Test

```sh
cargo test -p media
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
