# `vmm-nested-multi`

Pure-safe no_std multi-arch nested virtualization (VMCS12/eVMCS, ARM64 NV2/VNCR, RISC-V H-ext) and Hyper-V hv_vmbus/hv_sock

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/virt/vmm-nested-multi`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/arm64_nv2.rs`
- `src/hyperv.rs`
- `src/kani_proofs.rs`
- `src/riscv_h.rs`
- `src/vmcs12.rs`

## Build & Test

```sh
cargo test -p vmm-nested-multi
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
