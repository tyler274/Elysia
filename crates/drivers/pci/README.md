# `pci`

Architecture-independent PCIe ECAM, BAR decoding, MSI/MSI-X, and NVMe queue helpers

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/pci`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/amd.rs`
- `src/amd_vi.rs`
- `src/amd_vi_domain.rs`
- `src/gsp_msgq.rs`
- `src/gsp_r620.rs`
- `src/gsp_rm.rs`
- `src/nvidia.rs`
- `src/proptest_tests.rs`
- `src/switch.rs`

## Build & Test

```sh
cargo test -p pci
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
