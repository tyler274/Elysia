# `eac-lockdown`

Pure-safe `#![no_std]` kernel lockdown, command-line baseline, BPF LSM hook policy, and pre-enrollment attestation checks for Elysia's `elysian-eac` profile (`DAB-625`-`627`). Zero dependencies, zero `unsafe`, zero heap allocation, and zero embedded cryptographic secrets.

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/security/eac-lockdown`
- **Version:** `0.1.0`
- **License:** `Apache-2.0 OR MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/attestation.rs`
- `src/bpf_lsm.rs`
- `src/kani_proofs.rs`
- `src/policy.rs`

## Build & Test

```sh
cargo test -p eac-lockdown
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
