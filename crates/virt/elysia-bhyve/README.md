# `elysia-bhyve`

One-process-per-VM userspace VMM for Elysia /dev/kvm, sandboxed with Capsicum capability mode

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/virt/elysia-bhyve`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![forbid(unsafe_code)]`, Kani harnesses, Binary crate, Library crate

## Modules

- `src/exit_guard.rs`
- `src/guest.rs`
- `src/kani_proofs.rs`
- `src/policy.rs`
- `src/probe.rs`
- `src/serial.rs`

## Build & Test

```sh
cargo test -p elysia-bhyve
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
