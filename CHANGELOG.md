# Changelog

All notable changes to the Elysia kernel workspace and published crates are
documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this repository uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added pure-safe `riscv64` core primitives (`crates/core/riscv64/`: Sv39/Sv48/Sv57,
  PMP, PLIC/CLINT, trap, RVV 1.0, SBI v2.0, `hwprobe`, HSM latch) and thin
  `crates/kernel/src/arch/riscv64/` facade (`#251`, `#254`, `DAB-3439`, `DAB-3447`).
- Added Stage 2 VFS open parity, Linux New Mount API, `/proc/<pid>/fd` and
  `/dev/fd` magic links, `systemd 262` syscalls, and netfilter `CAP_NET_ADMIN`
  / `NFTA_RULE_EXPRESSIONS` parity (`#228`, `#229`, `#230`, `#233`, `#234`, `#244`).
- Added async MSI-X NVMe I/O completions, write-through `BlockCache`, POSIX
  byte-range `flock` locks, ext4 `S_IFSOCK`, UNIX98 PTY (`/dev/ptmx`,
  `/dev/pts/N`), `rt_sigtimedwait`, `DirFile::seek`, 4 KiB `splice`, and
  Linux-exact `kill(-1, sig)` (`#262`, `#264`, `#265`, `#267`, `#268`).
- Added NVMe GPT/FAT32 RW, `devfs` block nodes, `/sys/block`/`/sys/class/net`,
  UDP DNS sockets, and fail-closed `virtiofs` driver (`#255`, `DAB-3450`).

### Fixed

- Unblocked unmodified `systemd 262.2` boot, `dbus-broker`, `sshd`, `journald`,
  `gh`, FAT32 self-update, and `cargo test` inside L1 (`#236`, `#238`, `#240`,
  `#242`, `#243`, `#259`, `#260`, `#261`, `#269`, `#270`, `#271`).
- Halted idle CPUs (`sti; hlt` / `wfi`), reported `POLLHUP`/drain-before-EOF,
  and detached exited tasks from `TASK_LIST` (`#253`, `DAB-3448`).
- Fixed `sched_getaffinity`, `statfs`, `/proc` entries, `/sys/block/..`,
  `MemGuard` CPU 0 starvation, and BPF RFC 9669 / loop / detach verification
  (`#235`, `#237`, `#239`, `#241`, `#256`, `#266`).

### Changed

- Extracted pure-safe ZFS, KVM, BPF, and `NetlinkRxQueue` logic into standalone
  workspace crates (`#243`, `#252`, `DAB-3430`, `DAB-3446`).
- Selected host vs bare-metal publish target per crate in
  `.github/workflows/release-publish.yml` (`#227`).
- Wired `elysian-release-guard` verification into `.github/workflows/semver-check.yml`
  and `.github/workflows/release-publish.yml`.
- Added root `CHANGELOG.md` to track monotonic GitHub Releases and OIDC Trusted
  Publishing for `elysia` and `elysia-zfs`.

## [v0.1.0-alpha.4] - 2026-12-27

### Changed

- Tagged pre-release `v0.1.0-alpha.4` prior to the `#227`-`#271` cycle.

## [elysia-zfs 0.1.1] - 2026-12-22

### Changed

- Published `elysia-zfs` `0.1.1` to crates.io (pure-Rust `no_std` OpenZFS
  on-disk structures, checksums, XDR nvlist, and uberblock election).

## [elysia 0.1.0-alpha.2] - 2026-12-20

### Changed

- Prepared `elysia` `0.1.0-alpha.2` for SemVer 2.0.0 monotonic release tagging
  and OIDC Trusted Publishing via GitHub Releases.
