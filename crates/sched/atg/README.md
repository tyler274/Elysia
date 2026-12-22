# atg

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]`, zero-dependency
finite-dimensional Arithmetic Tensor Geometry (ATG) primitives for Elysia
(`DAB-582`, `DAB-734`).

## Modules

- `error_bound`: checked two-component fixed-point bounds (`eps_stat`,
  `eps_approx`) with sequential and parallel composition (`TwoErrorBound`).
- `convex_hull`: exact `i128` 2D orientation, Andrew's monotone chain convex
  hull, and certified Q16.16 Cauchy mean-width brackets (`mean_width_bounds`).
- `cat0`: integer Bruhat-Tits CN comparison inequality (`check_cn_inequality`),
  2D Euclidean Frechet barycenter, and discrete weighted tree metric
  (`TreeMetric`).
- `cut_rank`: exact `GF(2)` cut-rank via bit-packed Gaussian elimination
  (`cut_rank_gf2`), weighted cuts, symmetry, and submodularity/subadditivity
  verifiers.
- `kani_proofs`: zero-`kani::assume` bounded model-checking proofs plus
  explicit non-vacuous witness and falsification harnesses.

## Verification

Full unbounded algebraic proofs live in
`formal/verus/atg_geometry_invariants.rs` and core Lean 4 certificates live in
`formal/lean/`.

## License

Licensed under `MIT`.
