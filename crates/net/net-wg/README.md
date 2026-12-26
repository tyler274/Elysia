# `net-wg`

Pure-safe no_std WireGuard protocol core: Noise_IKpsk2 state machine, timers, cookie MAC1/MAC2 DoS mitigation, RFC 6479 replay window, AllowedIPs radix trie, key zeroization, and netlink codecs

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/net/net-wg`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/allowed_ips.rs`
- `src/cookie.rs`
- `src/crypto.rs`
- `src/kani_proofs.rs`
- `src/netlink.rs`
- `src/noise.rs`
- `src/replay.rs`
- `src/rfc_crypto.rs`
- `src/wire.rs`

## Build & Test

```sh
cargo test -p net-wg
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
