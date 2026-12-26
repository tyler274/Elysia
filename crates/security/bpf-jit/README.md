# `bpf-jit`

Pure-safe no_std eBPF JIT compiler (x86_64 Zen 5 and multi-arch scaffolds) with OpenBSD-style W^X policy for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/security/bpf-jit`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/aarch64.rs`
- `src/backend.rs`
- `src/kani_proofs.rs`
- `src/policy.rs`
- `src/riscv64.rs`
- `src/wx_backend.rs`
- `src/x86_64.rs`

## Build & Test

```sh
cargo test -p bpf-jit
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
