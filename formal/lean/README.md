# Lean 4 Certificates & Verus Refinement Links (`DAB-585`, `DAB-694`)

All certificates under `formal/lean/` are **core Lean 4** (zero Mathlib, zero
`sorry`, zero `admit`, zero custom `axiom`). CI (`.github/workflows/lean4.yml`)
installs Lean `4.35.0` (SHA-256 verified), compiles every `.lean` file with
`--require-lean`, verifies `#print axioms` stays inside standard core axioms
(`propext`, `Classical.choice`, `Quot.sound`), and checks every refinement link
below against real files and symbols in `crates/` and `formal/verus/`.

## Verus & Rust Refinement Cross-Reference

| Lean File | Lean Theorem | Verus/Rust File | Symbol |
| --- | --- | --- | --- |
| `formal/lean/AtgCyreneCertificate.lean` | `cutRank_submodular_general` | `crates/sched/elysia-atg-cyrene-sim/src/raidz_cut_rank.rs` | `mds_cut_rank_formula` |
| `formal/lean/AtgCyreneCertificate.lean` | `cutRank_eq_min4` | `crates/sched/elysia-atg-cyrene-sim/src/raidz_cut_rank.rs` | `verify_generator_cut_rank` |
| `formal/lean/AtgCyreneCertificate.lean` | `checkVramBudget_iff` | `crates/sched/elysia-atg-cyrene-sim/src/cert.rs` | `check_vram_budget` |
| `formal/lean/AtgCyreneCertificate.lean` | `valid_cert_vram_bounded` | `crates/sched/elysia-atg-cyrene-sim/src/cert.rs` | `AtgCyreneCertificate` |
| `formal/lean/AtgCyreneCertificate.lean` | `cyrene_mirror_cut_rank_table` | `crates/sched/elysia-atg-cyrene-sim/src/cyrene.rs` | `TreeEdge` |
| `formal/lean/AtgSchedulerCertificate.lean` | `parError_le_seqError` | `formal/verus/atg_geometry_invariants.rs` | `lemma_two_error_bound_parallel_le_sequential` |
| `formal/lean/AtgSchedulerCertificate.lean` | `parError_mono` | `formal/verus/atg_geometry_invariants.rs` | `lemma_two_error_bound_monotone_comm_assoc` |
| `formal/lean/AtgSchedulerCertificate.lean` | `orient2d_antisymm` | `formal/verus/atg_geometry_invariants.rs` | `lemma_orient_antisymmetric_and_self_zero` |
| `formal/lean/AtgSchedulerCertificate.lean` | `orient2d_translation_invariant` | `formal/verus/atg_geometry_invariants.rs` | `lemma_orient_translation_invariant` |
| `formal/lean/AtgSchedulerCertificate.lean` | `cutRank_budget_monotone` | `formal/verus/atg_geometry_invariants.rs` | `lemma_cut_rank_budget_monotone` |
| `formal/lean/AtgSchedulerCertificate.lean` | `ceilDiv_round_up_bounds` | `formal/verus/zfs_raidz_invariants.rs` | `lemma_div_mod_round_up` |
| `formal/lean/AtgSchedulerCertificate.lean` | `erasure_threshold_monotone` | `formal/verus/zfs_raidz_invariants.rs` | `lemma_erasure_threshold_monotonic` |

## Checking Locally

```sh
./scripts/check-lean.sh                                # static scan + lean if installed
./scripts/check-lean.sh --require-lean --check-links   # full CI gate (fails if lean absent)
./scripts/check-lean.sh --require-lean --check-links --json
./scripts/check-lean.sh --self-test                    # positive & negative scanner/axiom tests
```

With Nix:

```sh
nix shell nixpkgs#lean4 -c bash scripts/check-lean.sh --require-lean --check-links --json
```
