# `security-wire`

Pure-safe no_std dispatch state and self-tests wiring oci-sandbox, zfs-container-lease, eac-lockdown, vmm-nested-multi, and cve-proofs

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/security/security-wire`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Build & Test

```sh
cargo test -p security-wire
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
