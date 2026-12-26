# `riscv64`

Pure-safe no_std RISC-V 64 Sv39/Sv48/Sv57 MMU, PMP, and SBI v2.0 primitives for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/riscv64`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/elf.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/pmp.rs`
- `src/proptest_tests.rs`
- `src/sbi.rs`
- `src/sud.rs`
- `src/sv_mmu.rs`

## Build & Test

```sh
cargo test -p riscv64
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
