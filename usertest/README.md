# `usertest`

Internal crate `usertest` in `Elysia`.

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `usertest`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** Binary crate

## Modules

- `src/bhyve.rs`
- `src/bpf.rs`
- `src/capsicum.rs`
- `src/casefold_teb.rs`
- `src/dm_crypt.rs`
- `src/drm_kms.rs`
- `src/drm_prime.rs`
- `src/epoll.rs`
- `src/fault_policy.rs`
- `src/firewall.rs`
- `src/fpsimd.rs`
- `src/fs.rs`

## Build & Test

```sh
cargo test -p usertest
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
