# `elysia-riscv64-virt`

S-mode riscv64gc bring-up for QEMU virt on OpenSBI: SBI console, HSM SMP and an Sv39 W^X identity map

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/virt/elysia-riscv64-virt`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Binary crate, Library crate

## Modules

- `src/sigframe.rs`

## Build & Test

```sh
cargo test -p elysia-riscv64-virt
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
