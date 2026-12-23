---
name: elysia-formal-concurrency
description: Mandatory 4-tool formal and concurrency verification matrix for Elysia and elysian-realm (Loom, Verus, Kani, Lean 4), exact local commands, and the verifier blocking rule.
---

# Elysia Formal & Concurrency Verification

Use this skill whenever designing, implementing, reviewing, or auditing Rust code with concurrency, lock-free state machines, unbounded invariants, bit-exact parsers/validators, or mathematical certificates in `tyler274/Elysia` and `tyler274/elysian-realm`.

## 4-Tool Decision Matrix

Select every tool that matches the properties introduced or modified by a change:

| Tool | Required when code has | Guarantee | Rules |
| --- | --- | --- | --- |
| **Loom** | `Atomic*`, `Ordering::*`, lock-free rings/queues, IRQ-to-waker bridges, concurrent refcounts, pin-vs-reclaim, or GC races | Exhaustive DPOR exploration of thread interleavings and C11 memory-model orderings | Add `[target.'cfg(loom)'.dependencies]` (or `dev-dependencies`) `loom = "0.7"` and `src/loom_tests.rs`. Swap atomics behind `#[cfg(loom)]` / `#[cfg(not(loom))]`. |
| **Verus** | Unbounded `for all N` inductive invariants, ring wraparound, tokenized multi-actor protocols, refcount conservation, BAR/PAT/MMU invariants | Unbounded SMT-checked `proof fn` and `tokenized_state_machine!` proofs | Place modules in `formal/verus/*.rs` (auto-discovered by `scripts/run-verus.sh`). Zero `assume`/`admit`. |
| **Kani** | Bounded bit-exact Rust arithmetic, parser/codec safety, bounds checks, state-machine error paths | Exhaustive bounded CBMC model checking over real Rust code | Zero `kani::assume` in harnesses (use explicit `if` guards or pure constructors instead). Run with `--solver cadical`. |
| **Lean 4** + `leanexport` | Deep mathematical theorems, scheduling/ATG/deadlock-freedom proofs, zero-trust proof certificates | Kernel-checked proofs with optional NDJSON `3.1.0` referee export | Core Lean 4 only (no Mathlib, no `sorry`/`admit`/`axiom`/`unsafe`/`implemented_by`/`extern`). Standard axioms only: `Classical.choice`, `Quot.sound`, `propext`. |

## Exact Local Verification Commands

### Loom (DPOR concurrency models)

```sh
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 \
  cargo test --target x86_64-unknown-linux-gnu --release -p <crate> --lib loom_tests
```

Add new workspace crates with `loom_tests` to the `tier2-tcb-and-loom` job in `.github/workflows/ci.yml`.

### Verus (unbounded SMT proofs)

```sh
./scripts/run-verus.sh
```

Uses cached Verus under `~/.cache/elysia-verus/` (or `VERUS_BIN`). Every `.rs` file in `formal/verus/` is compiled and verified in parallel and must exit with 0 errors.

### Kani (bounded bit-exact Rust)

```sh
cargo kani -p <crate> --solver cadical -j --output-format terse
```

### Lean 4 (mathematical certificates)

```sh
./scripts/check-lean.sh --require-lean --check-links --json
```

### Hygiene & Proof Ratchet

```sh
./scripts/tcb-unsafe-audit.sh
./scripts/proof-ratchet.sh
```

## Verifier Blocking Rule

1. Missing Loom tests on **new or modified** `Atomic*`, lock-free queues/rings, IRQ-to-waker bridges, or concurrent multi-actor state is a **BLOCKING** audit finding unless explicitly waived in the PR body with `[followup-required: DAB-NNN]`.
2. `verus_proof_fns` and `loom_tests` in `formal/proof-ratchet.json` must grow monotonically alongside `kani_harnesses` and `miri_tests`.
3. Never commit `kani::assume`, Verus `assume`/`admit`, or Lean `sorry`/`admit`/custom `axiom` to make a check pass.
4. Keep Miri runs on `-Zmiri-tree-borrows -Zmiri-strict-provenance` with leak detection **enabled** (do not pass `-Zmiri-ignore-leaks`).
5. **Co-Location & Drift Gate (`DAB-769`)**: All kernel, bootloader, linker, and allocator specs and proofs MUST live in the owning repository alongside the code and be registered in `formal/proof-manifest.toml` (`python3 scripts/check-proof-drift.py`); never add kernel-domain proof crates to `elysian-realm`.
