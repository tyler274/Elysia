# `elysia-fw-tables`

Pure-safe no_std firmware table cursor and parsers for ACPI, Intel MP, PVH, and FDT

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/elysia-fw-tables`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/acpi.rs`
- `src/cursor.rs`
- `src/fdt.rs`
- `src/kani_proofs.rs`
- `src/mp.rs`
- `src/pvh.rs`

## Build & Test

```sh
cargo test -p elysia-fw-tables
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
