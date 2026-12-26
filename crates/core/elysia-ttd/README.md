# `elysia-ttd`

Host time-travel debugging engine, Pernosco WriteIndex queries, GDB RSP reverse server, and elysia-wire demux CLI for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/elysia-ttd`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![forbid(unsafe_code)]`, Binary crate, Library crate

## Modules

- `src/bridge.rs`
- `src/proptest_tests.rs`
- `src/replay.rs`
- `src/rsp_server.rs`
- `src/timeline.rs`

## Build & Test

```sh
cargo test -p elysia-ttd
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
