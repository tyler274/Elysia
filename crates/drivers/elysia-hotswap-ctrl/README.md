# elysia-hotswap-ctrl

Pure-safe (`#![forbid(unsafe_code)]`, `#![no_std]` with `alloc`, zero external
runtime dependencies) hot-swap control plane for `Elysia` (`DAB-1431`, `M23.4`).

## Purpose

Provides the `sysfs`/udev netlink event encoder, bounded event queue, device-path
and subsystem validators, fault-absorbing hot-swap phase state machine, and
lock-free `AtomicHotswapFence` coordinating CPU, PCIe, NVMe, Thunderbolt/USB4,
and CXL hot-add/hot-remove transitions.

## Guarantees

- `#![forbid(unsafe_code)]`, `#![no_std]` (+ `alloc`), `#![warn(missing_docs)]`.
- Rejects all-ones MMIO poison markers (`0xFFFF_FFFF`, `0xFFFF_FFFF_FFFF_FFFF`)
  and poison sequence IDs (`0`, `u64::MAX`).
- Strict `devpath` and `subsystem` validation rejecting path traversal (`..`),
  empty segments (`//`), NUL bytes, whitespace, and control characters.
- Bounded `HotswapEventQueue` (`MAX_HOTSWAP_EVENTS = 64`) with saturating drop
  accounting and strictly monotonic sequence numbers.
- Absorbing `HotswapPhase::Faulted` and lock-free `AtomicHotswapFence`
  verified with Loom DPOR, Kani (zero `kani::assume`), Miri Tree Borrows
  (leak-ON), and standalone Verus proofs.
