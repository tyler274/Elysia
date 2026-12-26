# `zcp`

Pure-safe no_std bounded Lua-subset evaluator for ZFS Channel Programs (zfs program / ZFS_IOC_CHANNEL_PROGRAM)

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/zfs/zcp`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/ast.rs`
- `src/eval.rs`
- `src/host.rs`
- `src/kani_proofs.rs`
- `src/lexer.rs`
- `src/limits.rs`
- `src/parser.rs`
- `src/value.rs`

## Build & Test

```sh
cargo test -p zcp
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
