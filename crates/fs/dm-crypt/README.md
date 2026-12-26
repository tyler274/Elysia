# `dm-crypt`

Pure-safe no_std aes-xts-plain64 sector cipher, LUKS2 header/keyslot validator, and read-only XFS superblock/AG header validator

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/fs/dm-crypt`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/crypto.rs`
- `src/dm.rs`
- `src/kani_proofs.rs`
- `src/kdf.rs`
- `src/luks2.rs`
- `src/xfs.rs`
- `src/xts.rs`

## Build & Test

```sh
cargo test -p dm-crypt
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
