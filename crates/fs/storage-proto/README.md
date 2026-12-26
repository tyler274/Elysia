# `storage-proto`

Pure-safe no_std AHCI, USB Attached SCSI (UAS), and Btrfs on-disk/wire codecs and validators for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/storage-proto`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/ahci.rs`
- `src/btrfs.rs`
- `src/kani_proofs.rs`
- `src/uas.rs`

## Build & Test

```sh
cargo test -p storage-proto
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
