# `fs-flash-tier`

Shared pure-safe `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` storage
cross-pollination core bringing `elysia-zfs` flash engineering to `fs-xfs`,
`fs-f2fs`, and `fs-bcachefs` (`DAB-1398`).

## Modules

- `flash_geometry`: NVMe Identify Namespace `lbads` / `NPWG` validation,
  `ashift=12` floor enforcement (preserving `SPA_MINBLOCKSHIFT=9` for explicit
  overrides), checked LBA/byte conversions, and per-filesystem block policy.
- `arc_mglru`: Multi-filesystem `T1`/`T2`/`B1`/`B2` ARC + 4-generation MGLRU
  hybrid cache with metadata bias, pin protection, cooperative watermark
  reclaim, and lock-free `AtomicPressureBudget`.
- `p2p_stream`: Fail-closed GPUDirect NVMe <-> GPU `dma-buf` P2P planner, CoW
  disjointness and TXG monotonicity validator, cross-filesystem streaming
  traits (`FlashExtentSource`, `GpuDmaSink`), and `AtomicP2pEpochFence`.

## Verification

- Standalone `no_std` checks on `x86_64-unknown-none` and
  `aarch64-unknown-none-softfloat`
- Host unit tests, Loom DPOR, Miri Tree Borrows strict-provenance (leak-check
  enabled), zero-`kani::assume` Kani proofs, and standalone Verus proof module
  `crates/fs/fs-flash-tier/proofs/verus/w79b_fs_flash_tier_invariants.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
