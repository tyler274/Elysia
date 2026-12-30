# Verus Proofs (`formal/verus/`)

All repository Verus proof modules have been colocated with their owning
crates under `crates/<domain>/<crate>/proofs/verus/` (with sibling
`proofs/manifest.toml` manifests).

Dual-mode discovery in `scripts/run-verus.sh`, `scripts/check-proof-drift.py`,
`scripts/proof-ratchet.sh`, and `crates/tools/elysia-xtask` continues to scan
`formal/verus/*.rs` alongside `crates/**/proofs/verus/*.rs` and
`crates/**/formal/verus/*.rs`.
