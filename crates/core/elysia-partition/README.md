# elysia-partition

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` deterministic multi-core
partitioning and AMC 20-193 interference mitigation crate for Elysia.

## Scope

Builds directly on `rt::multicore`, `rt::cache_partition`, and `rt::memguard`
to provide:

- **AMP / BMP / SMP tuMP (`tump.rs`)**: Time-Unified Multi-Processing schedule
  validation enforcing single-core AMP ownership, fixed-core BMP sets,
  confined SMP migration, disjoint safety cores, MIF skew bounds, and a
  lock-free `AtomicTuMpPhase` generation barrier.
- **AMC 20-193 interference mitigation (`amc20_193.rs`)**: Fixed-capacity
  shared-resource interference channel registry (`L2`/`L3` cache, DRAM bus,
  memory controller, interconnect, PCIe root, interrupt controller, DMA engine),
  hardware/software mitigation verification, disjoint safety CLOS mask checks,
  MemGuard bandwidth admission, overflow-checked worst-case interference delay
  bounds, and a lock-free monotonic `AtomicInterferenceLatch`.

## Verification

- Unit tests: `cargo test -p elysia-partition --target x86_64-unknown-linux-gnu --lib`
- Dual-arch `no_std`: `cargo +nightly check -p elysia-partition --target {x86_64-unknown-none,aarch64-unknown-none-softfloat}`
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysia-partition --target x86_64-unknown-linux-gnu --lib`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test -p elysia-partition --target x86_64-unknown-linux-gnu --release --lib`
- Kani: `cargo kani -p elysia-partition --solver cadical -j`
- Verus: `verus crates/core/elysia-partition/proofs/verus/elysia_partition_invariants.rs`
