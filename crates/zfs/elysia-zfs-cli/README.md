# `elysia-zfs-cli`

Pure-Rust OpenZFS multi-call CLI (zdb, zpool, zfs, ztest) backed by elysia-zfs

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/zfs/elysia-zfs-cli`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![forbid(unsafe_code)]`, Binary crate, Library crate

## Modules

- `src/bench_simd.rs`
- `src/dev_zfs.rs`
- `src/format.rs`
- `src/key.rs`
- `src/redteam.rs`
- `src/zdb.rs`
- `src/zfs.rs`
- `src/zhack.rs`
- `src/zinject.rs`
- `src/zpool.rs`
- `src/zstream.rs`
- `src/ztest.rs`

## Build & Test

```sh
cargo test -p elysia-zfs-cli
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
