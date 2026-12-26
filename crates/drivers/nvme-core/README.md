# `nvme-core`

Pure-safe no_std NVMe protective MBR/GPT parser and Host Memory Buffer (HMB) state machine

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/nvme-core`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/gpt.rs`
- `src/hmb.rs`

## Build & Test

```sh
cargo test -p nvme-core
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
