# Drop-in Proof Manifest Fragments (`formal/proof-manifest.d/`)

To avoid parallel-PR merge conflicts in `formal/proof-manifest.toml`, new proof
entries may be placed in standalone `*.toml` fragment files under this
directory (for example, `formal/proof-manifest.d/dab-123-my-feature.toml`).

Each fragment contains one or more `[[entry]]` tables using the exact same
schema as `formal/proof-manifest.toml`:

```toml
[[entry]]
proof = "crates/core/my-crate/proofs/verus/my_feature_invariants.rs"
targets = ["crates/core/my-crate/src/lib.rs"]
symbols = ["MyType"]
binding = "model-bound"
```

Rules enforced by `scripts/check-proof-drift.py`:
- Drop-in fragments must NOT define `[ratchet]` (ceilings stay centralized in
  `formal/proof-manifest.toml`).
- Duplicate `proof` paths across `formal/proof-manifest.toml` and any fragment
  fail validation.
- All fragments are loaded in sorted filename order and validated identically.
