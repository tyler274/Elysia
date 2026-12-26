# `iommu`

Pure-safe no_std AMD-Vi IOMMU protocol, page-table, command-ring, and domain state machine

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/iommu`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/amd_vi.rs`
- `src/hw_safeguards.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/quarantine.rs`
- `src/vm_domain.rs`

## Build & Test

```sh
cargo test -p iommu
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
