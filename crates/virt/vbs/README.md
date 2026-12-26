# `vbs`

Pure-safe no_std VBS & VSM (VTL0 vs VTL1) thin-hypervisor isolation policy crate for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/virt/vbs`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/backend.rs`
- `src/compat_profile/`
- `src/dma_drtm.rs`
- `src/enclave.rs`
- `src/gmet_npt.rs`
- `src/hvci.rs`
- `src/hvci_gmet/`
- `src/hyperv.rs`
- `src/kani_proofs.rs`
- `src/key_guard_bridge.rs`
- `src/lsa_guard.rs`
- `src/npt.rs`

## Build & Test

```sh
cargo test -p vbs
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
