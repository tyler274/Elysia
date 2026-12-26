# `elysia-atg-cyrene-sim`

Offline Cyrene 9950X3D + 4xNVMe + RTX 4090 ATG placement simulator, RAIDZ MDS cut-rank verifier, and certificate checker (zero kernel TCB impact)

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/elysia-atg-cyrene-sim`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![forbid(unsafe_code)]`, Kani harnesses, Binary crate, Library crate

## Modules

- `src/cert.rs`
- `src/cyrene.rs`
- `src/kani_proofs.rs`
- `src/raidz_cut_rank.rs`

## Build & Test

```sh
cargo test -p elysia-atg-cyrene-sim
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
