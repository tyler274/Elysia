# elysia-mlx5

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) `mlx5`-class hardware RDMA
contract crate for Elysia (`MIT OR Apache-2.0`).

## Modules

- **`cmd`:** bounded firmware command queue with slot ownership, payload
  ceiling (`4096` bytes), and token-matched completion.
- **`wqe_cqe`:** 16-byte `WqeCtrlSeg` and `WqeDataSeg` encoding/decoding,
  bounded power-of-two `WqeRing`, and 64-byte `Cqe64` `CqRing` with strict
  ownership-bit epoch parity.
- **`doorbell`:** Zen 5 `MOVDIRI` / `MOVDIR64B` BlueFlame doorbell contract
  with capability-gated fallback, 64-byte alignment checks, and lock-free
  monotonic `AtomicDoorbellPi`.
- **`gpudirect`:** GPUDirect RDMA `dma-buf` pinning and AMD-Vi IOTLB
  revoke-before-free lifecycle contract with lock-free `AtomicRevokeLatch`.

## Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Host unit tests (`cargo test -p elysia-mlx5 --target x86_64-unknown-linux-gnu`),
  Miri Tree Borrows with strict provenance and leak detection enabled, Loom
  DPOR (`#[cfg(all(test, loom))]`), zero-`kani::assume` Kani harnesses, and
  unbounded Verus SMT invariants in `formal/verus/mlx5_gpudirect_invariants.rs`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
