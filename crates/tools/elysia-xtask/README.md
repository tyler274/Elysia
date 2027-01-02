# elysia-xtask

Pure-Rust, zero-dependency (`std`-only, `#![forbid(unsafe_code)]`, `publish = false`) verification, ratchet, and parallel formal proof runner for `tyler274/Elysia` (`DAB-1914`, Milestone M45.12; `DAB-3503`, Milestone M63.5).

## Subcommands

- `proof-ratchet [--json] [--tcb-baseline PATH]`: pure-Rust replacement for `scripts/proof-ratchet.sh` + `proof-ratchet-scan.awk` without `jq`, `awk`, or Python. Verifies `formal/proof-ratchet.json` (`verus_proof_fns`, `kani_harnesses`, `loom_tests`, cfg-filtered `miri_tests`, `miri_doctests`, and `approved_escapes`) and `formal/tcb-ratchet.json` (`forbid_crates`, `crate_share.pct`, and `loc_share.pct` using exact JSON decimal comparison).
- `proof-drift [--repo-root PATH] [--manifest PATH] [--self-test]`: replaces `scripts/check-proof-drift.py`, discovering top-level `formal/{verus,lean,proof-manifest.d}`, colocated `crates/**/formal/{verus,lean,proof-manifest.toml}`, and unified `crates/**/proofs/{verus,lean,manifest.toml}` proofs (relative paths inside `proofs/manifest.toml` resolve against `proofs/` and reject escaping or dangling symlinks), validating bindings, targets, Rust symbol definitions, mirrored integer constants (including `as <type>` casts), unbound proof caps (empty `targets` must be `model-bound`), and workspace orphan-crate caps (`ratchet.max_orphan_crates`).
- `model-refinement [--repo-root PATH] [--self-test]`: replaces `scripts/check-model-refinement.py` and `scripts/test_check_model_refinement.py`, checking cross-file Verus-to-Rust integer constant and enum discriminant parity across all `PARITY_BINDINGS`.
- `kernel-facade-boundary [--check|--update|--json|--self-test]`: replaces `scripts/check-kernel-facade-boundary.py` (`elysian-kernel-facade-ratchet/v1`).
- `stale-brand [--self-test]`: replaces `scripts/check-no-stale-brand-refs.sh`, checking tracked files against `scripts/stale-brand-allowlist.txt` (with a full temporary git-repo self-test).
- `unsafe-ratchet [--baseline PATH]`: replaces `scripts/check-unsafe-ratchet.py` (`elysian-unsafe-ratchet/v1`).
- `release-bump (--check | --list-tier N | --bump <patch|minor|major|alpha> (--crate NAME | --all) [--dry-run]) [--manifest PATH]`: validates `docs/release/elysia-publish-tiers.toml`, emits deterministic tier lists for OIDC Trusted Publishing, and computes strict monotonic SemVer 2.0.0 bumps.
- `check-publish-tiers [--root PATH] [--manifest PATH] [--self-test]`: replaces `scripts/check-publish-tiers.py`, validating `docs/release/elysia-publish-tiers.toml` against the workspace transitive internal path-dependency closure of `root_crate` (exact membership, zero cycles, strict tier ordering, `elysia`-prefixed unique `crates_io_name`, and totals).
- `check-semver [--manifest PATH] [--repo PATH] [--tag TAG] [--prev-version VER] [--allow-equal] [--self-test]`: replaces `scripts/check-semver.py`, validating full SemVer 2.0.0 grammar, strict monotonicity against the highest valid `v*` git tag, release tag parity, and Conventional Commit bump guidance.
- `traceability {check <pr-body-file> <commit-messages-file>|self-test}`: replaces `scripts/check-traceability.sh`, enforcing Linear ticket references, canonical 6-section PR headings, placeholder rejection outside HTML comments, and AI attribution hygiene.
- `verify-verus [--jobs N]`: parallel `std::thread::scope` Verus runner covering top-level and colocated proofs (resolves `verus` from `$VERUS_BIN`, `PATH`, or `~/.cache/elysia-verus/`).
- `verify-lean [--jobs N] [--escape-scan-only]`: parallel `std::thread::scope` Lean 4 escape scanner and type-checker covering top-level and colocated proofs (resolves `lean` from `$LEAN` or `PATH`; fails closed when `lean` is absent unless `--escape-scan-only` is passed).

## Safety

- `#![forbid(unsafe_code)]` across the entire crate.
- Zero external crate dependencies; zero runtime dependencies on `jq`, `awk`, or Python.
- `publish = false`; excluded from `docs/release/elysia-publish-tiers.toml`.
