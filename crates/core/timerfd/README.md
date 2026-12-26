# `timerfd`

Pure-safe Linux timerfd state machine, deadline arithmetic, and cancel-on-set tracking

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/timerfd`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p timerfd
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
