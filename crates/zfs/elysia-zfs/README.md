# elysia-zfs

Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` OpenZFS implementation for Elysia.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Capabilities

- **On-disk & integrity (ZFS-M1)**: vdev labels (`L0..L3`), XDR `nvlist`, uberblock election, 128-byte `Blkptr`, and checksums (`fletcher2`, `fletcher4`, `sha256`, `blake3`, `zio_eck_t`).
- **ZIO & native encryption (ZFS-M2)**: multi-DVA failover, gang blocks, embedded block pointers, pure `no_std` decompression (`lz4`, `zle`, `zstd`), OpenZFS `aes-256-gcm` encryption (`PBKDF2-HMAC-SHA1`, `HKDF-SHA512`/`HKDF-SHA256`, `DSL_CRYPTO_KEY` unwrapping, `objset_phys_t` HMAC verification), and MOS/ZAP traversal.
- **Read/write ZPL & TXG (ZFS-M3a / M4a / M5)**: DSL datasets, snapshots, CoW clones, System Attributes (`SA`) and `xattr=sa`, POSIX ZPL operations, CoW TXG writer, metaslab/log-spacemap allocation, ZIL framing/replay, online self-healing scrub, RAIDZ, mirror vdevs, send/receive, and boot key handoff policy.

## Features and Usage

- Default features: `no_std` + `alloc` (no `std` dependency).
- `std`: enables host helpers and the `inspect_vdev` example.

```sh
cargo test --manifest-path crates/zfs/elysia-zfs/Cargo.toml --lib --target x86_64-unknown-linux-gnu
cargo run --manifest-path crates/zfs/elysia-zfs/Cargo.toml --features std --example inspect_vdev -- <vdev-image>
```

## Safety and Verification

- `#![forbid(unsafe_code)]` across the entire crate.
- Verified with host unit tests, proptest fuzzing, loom concurrency tests, strict-provenance Miri, Kani/CBMC bounded model checking, and OpenZFS `zdb` differential tests.

## Links and License

- Repository: [tyler274/Elysia](https://github.com/tyler274/Elysia)
- API documentation: [docs.rs/elysia-zfs](https://docs.rs/elysia-zfs)
- OS stack: [tyler274/elysian-realm](https://github.com/tyler274/elysian-realm)
- Upstream findings: `UPSTREAM_FINDINGS.md`
- License: MIT OR Apache-2.0.
