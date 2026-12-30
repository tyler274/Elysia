# elysia-tmr-oracle

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` multi-VM `2oo3`/TMR and
Byzantine fault-injection oracle, AMC 20-193 deterministic WCET bound evaluator,
and bounded fault-campaign runner for Elysia (`RT-M8.6`).

## Modules

- **`oracle.rs`**: Builds on `ftmr::exact::vote`, `ftmr::quorum::QuorumState`,
  and `ftmr::consensus::om1_vector` to inject single/dual VM faults (`BitFlip`,
  `Silent`, `Crash`, `Babble`, `StaleReplay`, `ByzantineEquivocate`), assert
  single-fault masking and dual-fault fail-closed behavior, and track state via
  the lock-free monotonic `AtomicOracleLatch`.
- **`wcet.rs`**: Overflow-checked AMC 20-193 WCET evaluator checking execution
  samples against `wcet_ns`, `wcet_ns + interference_margin_ns`, `deadline_ns`,
  and `max_ns - min_ns <= jitter_limit_ns` with zero heap allocation.
- **`campaign.rs`**: Fixed-capacity deterministic fault-campaign runner pairing
  `TmrVmOracle` with `WcetEvaluator` and a lock-free `AtomicCampaignCounter`
  so parallel workers never double-claim a case index.

## Verification

- Unit tests: `cargo test -p elysia-tmr-oracle --target x86_64-unknown-linux-gnu --lib`
- Dual-arch `no_std`: `cargo +nightly check -p elysia-tmr-oracle --target {x86_64-unknown-none,aarch64-unknown-none-softfloat}`
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysia-tmr-oracle --target x86_64-unknown-linux-gnu --lib`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test -p elysia-tmr-oracle --target x86_64-unknown-linux-gnu --release --lib`
- Kani: `cargo kani -p elysia-tmr-oracle --solver cadical -j`
- Verus: `verus crates/core/elysia-tmr-oracle/proofs/verus/tmr_wcet_oracle_invariants.rs`
