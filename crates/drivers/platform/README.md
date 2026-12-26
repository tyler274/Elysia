# `platform`

Pure-safe no_std Cyrene platform cores: fTPM 2.0 CRB, AMD PSP/CCP mailbox, FCH SMBus/sp5100_tco, k10temp, and spd5118 hwmon

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/drivers/platform`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/ftpm_crb.rs`
- `src/hwmon.rs`
- `src/kani_proofs.rs`
- `src/philia_handoff.rs`
- `src/profiles.rs`
- `src/psp_ccp.rs`
- `src/smbus_tco.rs`

## Build & Test

```sh
cargo test -p platform
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
