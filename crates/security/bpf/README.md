# `bpf`

Pure-safe no_std eBPF RFC 9669 ISA, BTF index, tnum/interval verifier, and bounded reference interpreter for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/security/bpf`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/arena.rs`
- `src/bpffs.rs`
- `src/btf.rs`
- `src/complexity.rs`
- `src/ebpf74/`
- `src/hooks.rs`
- `src/interp.rs`
- `src/isa.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/maps.rs`
- `src/pcc.rs`

## Build & Test

```sh
cargo test -p bpf
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
