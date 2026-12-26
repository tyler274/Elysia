# `rdma`

Pure-safe no_std RDMA control plane: acyclic verbs resource DAG, revoke-before-free DMA pin state machine, checked SGE bounds, and partition pin quotas for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/net/rdma`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/access.rs`
- `src/async_vhost.rs`
- `src/discovery.rs`
- `src/handle.rs`
- `src/ioctl_dispatch.rs`
- `src/kani_discovery.rs`
- `src/kani_proofs.rs`
- `src/kani_transport_vhost.rs`
- `src/loom_async_vhost.rs`
- `src/loom_discovery.rs`
- `src/loom_tests.rs`
- `src/loopback.rs`

## Build & Test

```sh
cargo test -p rdma
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
