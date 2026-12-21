# Lean 4 Certificate Template (`DAB-585`)

`AtgCyreneCertificate.lean` is a starter **core Lean 4** (zero Mathlib, zero
`sorry`, zero `axiom`) certificate schema mirroring:

- `crates/sched/elysia-atg-cyrene-sim/src/cert.rs` (`PlacementCert`, `check_vram_budget`)
- `crates/sched/elysia-atg-cyrene-sim/src/raidz_cut_rank.rs` (`mds_cut_rank_formula`)

## Checking locally (when Lean 4 is installed)

```sh
./scripts/check-lean.sh                # static zero-sorry/zero-axiom scan + lean if installed
./scripts/check-lean.sh --require-lean # fail closed if lean is absent (used by Tier 2 CI)
./scripts/check-lean.sh --self-test    # verify comment-aware escape scanner
```

Note: Lean 4 (`lean`/`lake`) is optional tooling and is **not** part of the
kernel TCB or default CI gate. When absent on a host, `./scripts/check-lean.sh`
runs the comment-aware zero-`sorry`/zero-`axiom` static scan and prints an
explicit notice that Lean compilation was skipped; finite-dimensional
properties remain checked in Rust by the `#![forbid(unsafe_code)]` verifier in
`crates/sched/elysia-atg-cyrene-sim/` (host unit tests, Miri strict provenance, and
zero-`kani::assume` Kani proofs).
