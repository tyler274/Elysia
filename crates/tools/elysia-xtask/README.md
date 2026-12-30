# elysia-xtask

Pure-Rust, zero-dependency (`std`-only, `#![forbid(unsafe_code)]`, `publish = false`) verification, ratchet, and parallel formal proof runner for `tyler274/Elysia` (`DAB-1914`, Milestone M45.12).

## Subcommands

- `proof-ratchet [--json]`: replaces `scripts/proof-ratchet.sh` + `proof-ratchet-scan.awk` without `jq`, `awk`, or Python. Verifies `formal/proof-ratchet.json` (`verus_proof_fns`, `kani_harnesses`, `loom_tests`, and `approved_escapes`).
- `proof-drift`: replaces `scripts/check-proof-drift.py`, discovering top-level `formal/{verus,lean,proof-manifest.d}`, colocated `crates/**/formal/{verus,lean,proof-manifest.toml}`, and unified `crates/**/proofs/{verus,lean,manifest.toml}` proofs (relative paths inside `proofs/manifest.toml` resolve against `proofs/`), validating bindings, targets, Rust symbol definitions, mirrored integer constants, and ratchet caps.
- `kernel-facade-boundary [--check|--update|--json]`: replaces `scripts/check-kernel-facade-boundary.py` (`elysian-kernel-facade-ratchet/v1`).
- `stale-brand [--self-test]`: replaces `scripts/check-no-stale-brand-refs.sh`, checking tracked files against `scripts/stale-brand-allowlist.txt`.
- `unsafe-ratchet [--baseline PATH]`: replaces `scripts/check-unsafe-ratchet.py` (`elysian-unsafe-ratchet/v1`).
- `release-bump (--check | --list-tier N | --bump <patch|minor|major|alpha> (--crate NAME | --all) [--dry-run]) [--manifest PATH]`: validates `docs/release/elysia-publish-tiers.toml`, emits deterministic tier lists for OIDC Trusted Publishing, and computes strict monotonic SemVer 2.0.0 bumps.
- `verify-verus [--jobs N]`: parallel `std::thread::scope` Verus runner covering top-level and colocated proofs (resolves `verus` from `$VERUS_BIN`, `PATH`, or `~/.cache/elysia-verus/`).
- `verify-lean [--jobs N] [--escape-scan-only]`: parallel `std::thread::scope` Lean 4 escape scanner and type-checker covering top-level and colocated proofs (resolves `lean` from `$LEAN` or `PATH`; fails closed when `lean` is absent unless `--escape-scan-only` is passed).

## Safety

- `#![forbid(unsafe_code)]` across the entire crate.
- Zero external crate dependencies; zero runtime dependencies on `jq`, `awk`, or Python.
- `publish = false`; excluded from `docs/release/elysia-publish-tiers.toml`.
