# `cpufreq-arm`

Pure-safe no_std ARM CPU frequency and energy scaling models: SCMI v3/v4 perf protocol, ACPI CPPC FFH/PCC, ARMv8.4 AMU FIE, Energy Model/EAS, and Apple Silicon DVFS

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/sched/cpufreq-arm`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/amu.rs`
- `src/apple_dvfs.rs`
- `src/cppc.rs`
- `src/em_eas.rs`
- `src/kani_proofs.rs`
- `src/scmi.rs`

## Build & Test

```sh
cargo test -p cpufreq-arm
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
