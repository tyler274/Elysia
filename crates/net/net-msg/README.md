# `net-msg`

Pure-safe no_std sendmsg/recvmsg SCM_RIGHTS ancillary control-message parsing and encoding

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/net/net-msg`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/rtnetlink.rs`

## Build & Test

```sh
cargo test -p net-msg
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
