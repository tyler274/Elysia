# `asym-sched`

Pure-safe no_std firmware-assisted asymmetric scheduler arbitration, misfit, asym_packing, and EAS delta-E

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/asym-sched`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/arbitration.rs`
- `src/assurance_oracle/`
- `src/descriptor.rs`
- `src/eas.rs`
- `src/kani_proofs.rs`
- `src/migration.rs`

## Build & Test

```sh
cargo test -p asym-sched
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
