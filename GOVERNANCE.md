# Governance

`Elysia` is an independent standalone repository in the **Elysian Realm OS Stack**, derived from [`hexagonal-sun/elysia-kernel`](https://github.com/hexagonal-sun/elysia-kernel). All upstream copyright and license notices (MIT / Apache-2.0) are preserved.

## Public Roadmap & Tracking

- Public Project V2 roadmap: https://github.com/users/tyler274/projects/1
- Companion repositories:
  - [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm)
  - [`tyler274/PhiLia093`](https://github.com/tyler274/PhiLia093)
  - [`tyler274/ElyLD`](https://github.com/tyler274/ElyLD)
  - [`tyler274/ElyMalloc`](https://github.com/tyler274/ElyMalloc)

## Contribution & Commit Policy

- All changes land through pull requests against `master`.
- Every non-merge commit must include a DCO 1.1 `Signed-off-by: Name <email>` trailer (`git commit -s`).
- Default-branch rulesets enforce cryptographic commit signatures (`required_signatures`).

## Releases & Supply Chain

- Releases follow [SemVer 2.0.0](https://semver.org/) and are validated on every PR via `.github/workflows/semver-check.yml` (`scripts/check-semver.py` targeting `crates/elysia/Cargo.toml`).
- Official `elysia` crate publications run strictly from signed GitHub Release tags (`v<version>`) through `.github/workflows/release-publish.yml`, split into a read-only `verify` job and an isolated `publish` job protected by `environment: crates-io`.
- Publishing uses GitHub Actions OIDC Trusted Publishing (`id-token: write` scoped strictly to `publish`, matching crates.io Trusted Publisher `#47364` for `elysia`) with `CARGO_REGISTRY_TOKEN` fallback only when explicitly configured.
