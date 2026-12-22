# fs-ceph

Pure-safe, `#![no_std]` (`alloc`), zero-dependency CephFS and RADOS
implementation for Elysia covering both the client mount path and in-process
`MON`, `OSD`, and `MDS` server daemons.

## Modules

- `crc32c`: Castagnoli CRC32C checksums matching Ceph wire integrity checks
  (validated against the RFC 3720 check vector `0xE306_9283`).
- `msgr2`: Ceph `msgr2` frame encoder and decoder with preamble, segment
  lengths, epilogue flags, per-segment CRC32C, and tamper rejection.
- `crush`: Deterministic weighted CRUSH-style placement selecting distinct
  failure-domain `up && in` OSD acting sets with bounded arithmetic.
- `mon`: `MON` quorum consensus state machine maintaining `fsid`-pinned,
  strictly monotonic `ClusterMap` epochs (`OsdMap` and `MdsMap`).
- `osd`: `OSD` PG object store with write-ahead replication log, strict
  majority quorum commit, epoch fencing, and CRC32C-verified reads.
- `mds`: `MDS` POSIX inode tree and capability lease manager enforcing
  conflict-driven cap revocation before granting exclusive write caps.
- `cluster`: End-to-end `CephCluster` and `CephClient` communicating over
  encoded `msgr2` frames for `mount`, `mkdir`, `create`, `write`, `read`,
  `stat`, `readdir`, `unlink`, and `umount`.

## Safety and Verification

- `#![forbid(unsafe_code)]` across the entire crate.
- Zero external runtime dependencies (`MIT OR Apache-2.0`).
- Verification commands:

```sh
cargo test --manifest-path crates/fs/fs-ceph/Cargo.toml
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --manifest-path crates/fs/fs-ceph/Cargo.toml
cargo +nightly-2026-08-21 kani --manifest-path crates/fs/fs-ceph/Cargo.toml \
  --solver cadical
```
