# `tt-sync`

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`, zero runtime dependencies,
zero heap allocations) time-triggered global clock synchronization and Bus
Guardian policing crate for Elysia.

Complements `crates/core/ftmr` (`clock_sync`, `bus_guardian`) without modifying
or duplicating it.

## Modules

- `ptp`: IEEE 1588v2 PTP common header and 80-bit timestamp big-endian codecs,
  exact E2E two-step delay/offset math (`compute_e2e_offset_delay`), slew-limited
  integer PI clock servo (`ClockServo`), and BMCA dataset comparison
  (`compare_bmca`).
- `tas`: IEEE 802.1Qbv Time-Aware Shaper Gate Control Lists (`TasSchedule`),
  guard-band egress admission (`admit_egress`), and per-port ingress Bus
  Guardian policing (`BusGuardianPolicy`) with fail-closed quarantine
  (`FaultState::Isolated`).
- `tte`: SAE AS6802 TTEthernet Protocol Control Frame (`PcfFrame`) codecs and
  bounded Byzantine Fault-Tolerant Midpoint (`fault_tolerant_midpoint`)
  `CompressionMaster<N>` with clique-divergence rejection.
- `sync_bus`: lock-free single-writer/multi-reader seqlock
  (`SharedClockSnapshot`) and monotonic `AtomicGuardianLatch`, dual-targeted
  for `core::sync::atomic` and `loom::sync::atomic`.

## Verification

- Host unit tests & Miri strict-provenance Tree Borrows (leak-ON): `10/10`
- Loom DPOR concurrency tests (`LOOM_MAX_PREEMPTIONS=2`): `2/2`
- Kani bounded model checking (zero `kani::assume`): `5/5`
- Verus (`crates/net/tt-sync/proofs/verus/tt_sync_invariants.rs`, registered in
  `formal/proof-manifest.toml`): `4 verified, 0 errors`
