# `nested-svm`

Pure-safe no_std nested AMD SVM NPT walk, intercept routing, snapshot, and VMEXIT reflection policy

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/virt/nested-svm`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/kani_proofs.rs`
- `src/shadow_asid.rs`

## Build & Test

```sh
cargo test -p nested-svm
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
