# `vmm`

Pure-safe AMD SVM (VMCB, VMEXIT, NPT) and KVM ABI primitives for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/virt/vmm`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/cow_oracle/`
- `src/ftmr_channel.rs`
- `src/kani_proofs.rs`
- `src/kvm_abi.rs`
- `src/loom_tests.rs`
- `src/nested.rs`
- `src/npt.rs`
- `src/passthrough.rs`
- `src/proptest_tests.rs`
- `src/shadow_npt.rs`
- `src/vcpu_sync.rs`
- `src/vmcb.rs`

## Build & Test

```sh
cargo test -p vmm
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
