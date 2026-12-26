# `net-fw`

Pure-safe no_std stateful nftables firewall, conntrack, NAT, rpfilter, and netlink codec for Elysia

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/net/net-fw`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/conntrack.rs`
- `src/control.rs`
- `src/firewall.rs`
- `src/kani_proofs.rs`
- `src/nat.rs`
- `src/netlink.rs`
- `src/packet.rs`
- `src/rpfilter.rs`
- `src/rules.rs`
- `src/tests.rs`
- `src/vnet.rs`

## Build & Test

```sh
cargo test -p net-fw
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
