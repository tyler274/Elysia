# `proc-vm`

Process virtual-memory management (VMAs, memory maps, CoW, ELF loading)

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/proc-vm`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/memory_map/`
- `src/vmarea.rs`

## Build & Test

```sh
cargo test -p proc-vm
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
