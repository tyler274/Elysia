# `model-refinement`

Stateful model-to-implementation refinement harnesses binding zswap, bpf, vbs, rdma, and elysia-zfs production state machines to their Verus specification invariants

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/verification/model-refinement`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p model-refinement
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
