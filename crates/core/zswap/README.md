# `zswap`

Pure-safe no_std zswap pool: zsmalloc-style slab allocator, virtual swap slot table with same_filled dedup and large folios, split load/store accounting, batched free, and LRU writeback coalescing

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/zswap`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/cgroup.rs`
- `src/codecs.rs`
- `src/crypto_proofs/`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/mglru.rs`
- `src/oracle/`
- `src/pool.rs`
- `src/shrinker.rs`
- `src/swap_slot.rs`
- `src/swapfile.rs`
- `src/sysfs.rs`

## Build & Test

```sh
cargo test -p zswap
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
