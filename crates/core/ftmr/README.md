# ftmr

Pure-safe `#![no_std]`, `#![forbid(unsafe_code)]` redundancy voting, agreement,
clock synchronization, bus-guardian policing, and wait-free typed replica rings
for Elysia-RT multi-computer fault tolerance (`DAB-270`, `DAB-267`, `DAB-263`).

## Modules

- `channel`: redundant channel identifiers and healthy-channel bitmasks.
- `quorum`: monotone `2oo3 -> 2oo2 -> 1oo1 -> FailSafe` degradation state machine.
- `exact`: bitwise and BLAKE3-digest `2oo3` / `2oo2` voters.
- `inexact`: Mid-Value Select (MVS) with sliding tolerance, persistence counters,
  and the `COM/MON` comparator.
- `consensus`: Byzantine `OM(1)` for `N = 4` and signed `SM(1)` for `N = 3`.
- `clock_sync`: AS6802-style Fault-Tolerant Midpoint and clique detection.
- `bus_guardian`: per-channel arrival-window and byte-budget ingress policing.
- `replica_ring`: wait-free typed SPSC replica rings (`ChannelReplicaRing`,
  `TmrReplicaGroup`, `ComMonReplicaPair`, `Om1ReplicaGroup`) bridged into
  `crates/virt/vmm/src/ftmr_channel.rs`.

## Verification

- `#![forbid(unsafe_code)]`, `#![no_std]` (outside `test`/`loom`).
- Host unit and property tests: `cargo test -p ftmr --lib`.
- Miri strict-provenance Tree Borrows (leak detection enabled).
- Loom DPOR (`RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2`) on `quorum` and `replica_ring`.
- Kani bounded proofs with zero `kani::assume` (`src/kani_proofs.rs`).
- Unbounded Verus SMT invariants in `formal/verus/ftmr_voting_invariants.rs`
  (bound via `formal/proof-manifest.toml`).

## License

Licensed under `MIT`.
