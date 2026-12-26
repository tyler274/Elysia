# Euclidean and Arithmetic Tensor Geometry Evaluation (`DAB-551`)

Status: R&D evaluation complete (`M9 / DAB-551`, Wave 70 Track `70C`).
Scope: `crates/sched/atg`, `crates/sched/atg-sched`.

## 1. Purpose and Non-TCB Guardrail

This note evaluates finite-dimensional Euclidean and arithmetic tensor geometry
primitives (`mean_width_price`, `cut_rank_bound`, `cat0_placement_cost`) for
potential use in Elysia verifiers, formal provers, and asymmetric CPU
schedulers.

Guardrail: unrefereed preprints and infinite-dimensional tensor-geometry claims
are never admitted as trusted kernel axioms. Every primitive shipped in `atg`
and `atg-sched` is finite-dimensional, uses checked integer or Q16.16
fixed-point arithmetic (zero floating point, zero `unsafe`, zero heap
allocation), fails closed on overflow or invariant violation, and acts strictly
as an advisory score below hard affinity and `rt_isolated_cpu_mask` exclusion.

## 2. Shipped Evaluators and Algorithmic Complexity

| Primitive | Location | Complexity | Allocation | Failure Mode |
| --- | --- | --- | --- | --- |
| `mean_width_price(w_lo_q16, w_hi_q16, unit_rate_q16)` | `crates/sched/atg/src/tensor_eval.rs` | `O(1)` | `0 B` | `VerificationFailed` if `w_lo > w_hi`; `Overflow` |
| `cut_rank_bound(left, right, edge_rank, max_budget)` | `crates/sched/atg/src/tensor_eval.rs` | `O(1)` | `0 B` | `VerificationFailed` if `edge_rank > min(left, right)` or `> max_budget` |
| `cat0_placement_cost(dist_sq, rank, w_d_q16, w_c_q16)` | `crates/sched/atg/src/tensor_eval.rs` | `O(1)` | `0 B` | `Overflow` on checked `u128` multiply/add or `u64` narrow |
| `compare_greedy_vs_atg(target, cands, weights)` | `crates/sched/atg-sched/src/eval.rs` | `O(c)` (`c <= 32`) | `0 B` | `NoEligibleCore` / `CapacityExceeded` / `AtgError` |
| `convex_hull` + `mean_width_bounds` (existing) | `crates/sched/atg/src/convex_hull.rs` | `O(n log n)` (`n <= 16`) | `0 B` | `CapacityExceeded` / `CoordinateOutOfRange` / `Overflow` |
| `cut_rank_gf2` (existing) | `crates/sched/atg/src/cut_rank.rs` | `O(n^2)` bit-packed (`n <= 64`) | `0 B` | `AsymmetricGraph` / `InvalidTopology` / `CapacityExceeded` |

Note on Q16.16 unit consistency: `cat0_placement_cost` intentionally keeps both
terms in exact Q16.16 units (`site_dist_sq * w_d_q16 + rank * w_c_q16`). An
earlier draft shifted only the distance term by `16` bits, mixing unscaled and
Q16.16 terms; unit tests caught this immediately before commit, and the
lossless formulation avoids rounding drift.

## 3. Measured Comparison on Zen 5

Hardware and toolchain: `AMD Ryzen 9 9950X3D 16-Core Processor`, Linux host
target `x86_64-unknown-linux-gnu`, `--release` profile, test harness
`crates/sched/atg-sched/tests/tensor_geom_eval.rs` (`50,000` iterations).

Synthetic topology: 8-core dual-CCD layout (CCD0 V-Cache cores `0..4` with
core `0` hard RT-isolated; CCD1 Frequency cores `4..8` with core `6`
disallowed and slightly lower static `delta_energy` but higher topological
distance and interference rank). Evaluated across `6` deterministic workload
target coordinates with `EvalWeights::DEFAULT` (`dist_weight_q16 = 1.0`,
`cut_weight_q16 = 64.0`, `max_cut_budget = 64`).

| Metric | Measured Value |
| --- | --- |
| Target workloads evaluated | `6` |
| ATG strictly better / tied / worse | `5 / 1 / 0` |
| Hard RT / affinity violations (greedy / ATG) | `0 / 0` |
| Greedy baseline total composite cost (Q16.16) | `106,823,680` (`1630.00` units) |
| ATG geometry total composite cost (Q16.16) | `14,745,600` (`225.00` units, `7.24x` lower) |
| Combined `O(1)` evaluator loop (`mean_width_price` + `cut_rank_bound` + `cat0_placement_cost`) | `0.40 ns/op` |
| Full 8-core `compare_greedy_vs_atg` scan | `27.45 ns/op` |

Caveats on microbenchmark numbers:
1. The `0.40 ns/op` combined loop executes independent arithmetic across
   iterations with a single `black_box(sink)` at loop exit, so out-of-order
   execution and pipelining overlap the three `O(1)` calls; real per-wakeup
   latency will be dominated by cache misses reading topology tables and
   candidate load state rather than arithmetic.
2. The `7.24x` composite-cost reduction measures the exact objective ATG
   optimizes on a topology where energy-only greedy ignores CCD distance and
   shared-cache interference; it does not by itself predict application wall
   time without live multi-CCD workloads under QEMU/bare-metal (`DAB-638`).

## 4. Verification Summary

- `atg` unit tests: `12/12` pass (including rounding, validation, and overflow
  boundaries).
- `atg-sched` integration tests: `4/4` (`atg_sched_tests`) + `1/1`
  (`tensor_geom_eval`) pass.
- Dual-arch bare-metal `no_std` checks (`x86_64-unknown-none`,
  `aarch64-unknown-none-softfloat`) pass for both `atg` and `atg-sched`.
- Verus (`0.2026.12.13.c2ee748`, zero escapes):
  `formal/verus/w70c_tensor_geom_eval_invariants.rs` (`9 verified, 0 errors`)
  and existing `formal/verus/atg_geometry_invariants.rs` (`57 verified, 0 errors`).
- Kani `0.68.0` (zero `kani::assume`): 3 new harnesses in `atg` and 1 new
  harness in `atg-sched`.
- Miri Tree Borrows strict-provenance (leak detection enabled) on `tensor_eval`
  and `tensor_geom_eval`.

## 5. Engineering Go / No-Go Recommendations

| Target Surface | Recommendation | Rationale |
| --- | --- | --- |
| Scheduler wakeup / tick hot path (hull & `GF(2)` elimination) | **NO-GO** | `O(n log n)` hull and `O(n^2)` Gaussian elimination add unnecessary jitter inside the critical wakeup path; compute per epoch or offline instead. |
| Scheduler hot path (`O(1)` precomputed evaluators) | **CONDITIONAL GO** | `mean_width_price`, `cut_rank_bound`, and `cat0_placement_cost` are branch-light, overflow-checked, zero-alloc, and `~27 ns` for an 8-core scan; keep strictly advisory below hard RT isolation and affinity. |
| Offline cluster placement, CCD-affinity & advisory EPP pricing | **GO** | Cleanly captures locality vs interference trade-offs with post-hoc runtime verification and zero-float determinism. |
| Formal verifiers & provers (axioms from preprints) | **NO-GO** | Never place unrefereed theory inside the TCB. |
| Formal verifiers & provers (finite-dim checked certificates) | **GO** | Finite-dimensional integer/Q16.16 witnesses (`Verus` + `Kani` zero-`assume` + runtime verifiers) cleanly separate search from verification. |
| High-dimensional tensor networks (`d >> 2`) in kernel | **NO-GO** | Super-linear memory/compute cost and `u128` overflow pressure outweigh gains over tree/CCD distance metrics and `GF(2)` cut-rank for `n <= 64`. |

## 6. Follow-Up Work

- Validate live dual-CCD scheduling impact on real Zen 5 hardware once
  bare-metal benchmarking exits `[hardware-blocked: DAB-638]`.
- Keep `atg` and `atg-sched` strictly outside the kernel TCB; any future
  integration into `schedutil` or `asym-sched` must preserve fail-closed
  fallback when overflow or verification failure occurs.
