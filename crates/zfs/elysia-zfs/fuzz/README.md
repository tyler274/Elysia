# `elysia-zfs-fuzz`

Shared bounded panic-free parser/reconstruction entry points for `elysia-zfs` libFuzzer targets and deterministic corpus replay tests.

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/zfs/elysia-zfs/fuzz`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p elysia-zfs-fuzz
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
