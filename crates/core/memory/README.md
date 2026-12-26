# `memory`

Typed addresses, regions, page allocators, paging traits, address spaces, and kbuf

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/memory`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, Loom DPOR tests, Library crate

## Modules

- `src/address.rs`
- `src/address_space.rs`
- `src/allocators/`
- `src/asi_secret.rs`
- `src/claimed_page.rs`
- `src/direct_map_reserve.rs`
- `src/kbuf.rs`
- `src/kva_arena.rs`
- `src/loom_tests.rs`
- `src/mseal_xom.rs`
- `src/page.rs`
- `src/paging/`

## Build & Test

```sh
cargo test -p memory
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
