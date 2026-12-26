# `macho`

Pure-safe no_std Mach-O 64-bit, Universal/Fat binary, and dyld header validation parser

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/macho`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/chained_fixups.rs`
- `src/codesig.rs`
- `src/darwin_abi.rs`
- `src/darwin_metal_kani.rs`
- `src/darwin_metal_loom.rs`
- `src/header.rs`
- `src/kani_proofs.rs`
- `src/load_cmd.rs`
- `src/metal_bridge.rs`
- `src/validate.rs`

## Build & Test

```sh
cargo test -p macho
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
