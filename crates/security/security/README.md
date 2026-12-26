# `security`

Pure-safe no_std exploit mitigations: canonical uaccess validation, ptrace/partition confinement, and kptr/CPU policy for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/security/security`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/bpf_cap.rs`
- `src/capsicum.rs`
- `src/driver_containment.rs`
- `src/eac_linux_v2.rs`
- `src/io_uring_cbpf.rs`
- `src/kani_proofs.rs`
- `src/kcfi_cet.rs`
- `src/landlock.rs`
- `src/lockdown.rs`
- `src/mitigations.rs`
- `src/pinsyscalls.rs`
- `src/pke_cet.rs`

## Build & Test

```sh
cargo test -p security
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
