# `input`

Pure-safe no_std Linux evdev and uinput ioctl decoding, capability bitsets, and bounded event queue

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/input`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/pressure_vessel.rs`

## Build & Test

```sh
cargo test -p input
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
