# `cpufreq-amd`

Pure-safe no_std AMD CPPC/amd-pstate, prefcore, CAS, AMDI0101 3D V-Cache, AMDI0112 PMF, Zen 6 EPP, and AMDI0104 HFI cores

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/cpufreq-amd`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/amd_fw_pipeline.rs`
- `src/cat_mba.rs`
- `src/cppc.rs`
- `src/epp.rs`
- `src/hfi.rs`
- `src/kani_proofs.rs`
- `src/x3d_cas.rs`

## Build & Test

```sh
cargo test -p cpufreq-amd
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
