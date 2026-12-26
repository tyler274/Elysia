# `oci-sandbox`

Pure-safe no_std Elysia rootless OCI sandbox core (zero-SUID SubIdGrant, pod.sock peer/pidfd auth, 3-tier containment)

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/security/oci-sandbox`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/containment.rs`
- `src/kani_proofs.rs`
- `src/nested_containment.rs`
- `src/oci_containment/`
- `src/pod_sock.rs`
- `src/subid.rs`

## Build & Test

```sh
cargo test -p oci-sandbox
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
