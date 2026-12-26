# `elysia-uefi`

UEFI PE32+ EFI-stub / UKI loader for Elysia x86_64 (PhiLia093 Secure Boot compatible)

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/boot/elysia-uefi`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, Binary crate, Library crate

## Modules

- `src/uefi_abi.rs`

## Build & Test

```sh
cargo test -p elysia-uefi
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
