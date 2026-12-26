# Changelog

All notable changes to the Elysia kernel workspace and published crates are
documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this repository uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Wired `elysian-release-guard` verification into `.github/workflows/semver-check.yml`
  and `.github/workflows/release-publish.yml`.
- Added root `CHANGELOG.md` to track monotonic GitHub Releases and OIDC Trusted
  Publishing for `elysia` and `elysia-zfs`.

## [elysia-zfs 0.1.1] - 2026-12-22

### Changed

- Published `elysia-zfs` `0.1.1` to crates.io (pure-Rust `no_std` OpenZFS
  on-disk structures, checksums, XDR nvlist, and uberblock election).

## [elysia 0.1.0-alpha.2] - 2026-12-20

### Changed

- Prepared `elysia` `0.1.0-alpha.2` for SemVer 2.0.0 monotonic release tagging
  and OIDC Trusted Publishing via GitHub Releases.
