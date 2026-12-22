# fs-nfs

Pure-safe, `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` NFSv3 and NFSv4.x
client/server state machine, Kerberos 5 / `RPCSEC_GSS` authenticator and replay
cache, and `elysia-zfs` export, ACL, and snapshot interop adapter for Elysia.

## Overview

- **XDR & ONC RPC (`xdr`, `rpc`)**: RFC 4506 bounded XDR encoding/decoding
  with strict zero-padding checks and RFC 5531 call/reply framing.
- **Kerberos 5 / `RPCSEC_GSS` (`kerberos`)**: RFC 4120 principal/realm
  validation, timestamp skew checks, RFC 2203 `krb5`/`krb5i`/`krb5p` service
  descriptors, sliding-window sequence replay cache, and MIC integrity framing.
- **`elysia-zfs` Interop (`zfs_interop`)**: Dataset export policy table,
  canonical export-root path confinement, `root_squash`/`all_squash`, NFSv4 to
  ZFS ACL translation, and read-only `.zfs/snapshot/<name>` exposure.
- **NFSv3 & NFSv4.x (`nfs3`, `nfs4`)**: NFSv3 RPC codecs and full NFSv4.x
  (RFC 7530/8881) `COMPOUND` client/server state machine enforcing current
  filehandles, `OPEN`/`CLOSE` `stateid` seqids, `SEQUENCE` slots, and export
  permissions.

## Quick Usage

```rust
use fs_nfs::nfs4::{Nfs4Client, Nfs4Op, Nfs4Server};
use fs_nfs::zfs_interop::{ExportEntry, ExportTable, SquashMode};

let mut exports = ExportTable::new();
exports.add_export(ExportEntry::new(
    "tank/shared",
    "/shared",
    false,
    SquashMode::RootSquash,
    true,
)).unwrap();

let mut server = Nfs4Server::new(exports);
let mut client = Nfs4Client::new();
let wire = client.encode_compound(1, 0, &[Nfs4Op::PutRootFh, Nfs4Op::GetFh]).unwrap();
let _reply = server.handle_rpc_frame(&wire);
```

## Safety & Verification

- `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, zero external deps.
- Note: the built-in `RPCSEC_GSS` integrity/MIC helper provides a deterministic
  protocol framing model intended to be backed by a platform Kerberos AEAD
  provider in production deployments.
- Unit + end-to-end client/server integration tests, Miri strict-provenance
  Tree Borrows (leak detection enabled), and zero-`kani::assume` Kani proofs.

## Links

- Repository: <https://github.com/tyler274/Elysia>

## License

Dual-licensed under `MIT OR Apache-2.0`.
