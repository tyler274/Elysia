# `arch`

Architecture-specific paging implementations for arm64 and x86_64

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/arch`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, Loom DPOR tests, Library crate

## Modules

- `src/arm64/`
- `src/direct_map_policy.rs`
- `src/loom_tests.rs`
- `src/paging_arch.rs`
- `src/pg_ops.rs`
- `src/x86_64/`

## Build & Test

```sh
cargo test -p arch
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
