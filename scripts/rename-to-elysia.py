#!/usr/bin/env python3
"""Idempotent M10 workspace rename planner/applier: Elysia/libkernel-* -> Elysia.

Generates and optionally applies the 1-to-1 crate rename plan described in
`docs/M10_ELYSIA_RENAME_PLAN.md`, with optional domain-grouped target layout
(`crates/{core,sched,fs,zfs,net,drivers,security,virt}/`). Preserves git
attribution URLs (`github.com/tyler274/elysia-kernel`,
`github.com/hexagonal-sun/elysia-kernel`) and historical `CHANGELOG.md` files.

Usage:
  scripts/rename-to-elysia.py --dry-run
  scripts/rename-to-elysia.py --dry-run --pilot-fs-only
  scripts/rename-to-elysia.py --dry-run --pilot-fs-only --domain-grouped
  scripts/rename-to-elysia.py --dry-run --domain-grouped
  scripts/rename-to-elysia.py --apply --pilot-fs-only --domain-grouped
  scripts/rename-to-elysia.py --apply --domain-grouped
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import tomllib

ALLOWLIST_PATH_SUBSTRINGS: tuple[str, ...] = (
    "CHANGELOG.md",
    "docs/M10_ELYSIA_RENAME_PLAN.md",
    "scripts/rename-to-elysia.py",
    "scripts/test_rename_to_elysia.py",
    "scripts/check-no-moss-refs.sh",
    ".git/",
    "target/",
)

REMOTE_URL_RE = re.compile(r"github\.com[:/](?:tyler274|hexagonal-sun)/elysia-kernel(?:\.git)?")
SCAN_SUFFIXES: tuple[str, ...] = (
    ".rs",
    ".toml",
    ".sh",
    ".py",
    ".yml",
    ".yaml",
    ".md",
    ".json",
    ".ld",
)

DOMAIN_GROUPS: tuple[str, ...] = (
    "core",
    "sched",
    "fs",
    "zfs",
    "net",
    "drivers",
    "security",
    "virt",
)

# Paths kept verbatim for external compatibility (e.g. crates.io Trusted Publishing
# and release/semver workflows targeting `crates/elysia/Cargo.toml`).
PRESERVED_PATHS: tuple[str, ...] = ("crates/elysia",)

# Package names kept verbatim for downstream git dependencies (e.g. `PhiLia093`
# depends on `elysia-zfs` by package name). Directories may still move into their
# domain group under `--domain-grouped`.
PRESERVED_PKGS: tuple[str, ...] = ("elysia-zfs",)

# Canonical mapping from post-rename package name (`new_pkg`) to one of the
# 8 domain groups under `crates/<domain>/<new_pkg>`. Keying on `new_pkg` keeps
# the table invariant across pre-rename, flat-rename, and domain-grouped layouts.
CRATE_DOMAIN_MAP: dict[str, str] = {
    # core (35 under crates/ + top-level libkernel -> crates/core/elysia-lib)
    "arch": "core",
    "clone": "core",
    "cpu": "core",
    "elysia": "core",
    "elysia-core": "core",
    "elysia-fw-tables": "core",
    "elysia-lib": "core",
    "elysia-ostd": "core",
    "elysia-recover": "core",
    "elysia-ttd": "core",
    "epoll": "core",
    "exit-state": "core",
    "fd-table": "core",
    "ftmr": "core",
    "futex": "core",
    "iov": "core",
    "irq-core": "core",
    "itimer": "core",
    "macho": "core",
    "memory": "core",
    "ntsync": "core",
    "perf": "core",
    "prctl": "core",
    "proc": "core",
    "proc-dir": "core",
    "proc-fmt": "core",
    "proc-vm": "core",
    "ptrace": "core",
    "riscv64": "core",
    "sync": "core",
    "timerfd": "core",
    "ttd": "core",
    "userfaultfd": "core",
    "uts": "core",
    "wait": "core",
    "zswap": "core",
    # sched (13)
    "asym-sched": "sched",
    "atg": "sched",
    "atg-sched": "sched",
    "cpufreq": "sched",
    "cpufreq-amd": "sched",
    "cpufreq-arm": "sched",
    "cpufreq-intel": "sched",
    "cpufreq-rv": "sched",
    "elysia-atg-cyrene-sim": "sched",
    "partition": "sched",
    "rt": "sched",
    "sched-policy": "sched",
    "sched-state": "sched",
    # fs (23: 9 pilot fs-* + 14 VFS/file/storage crates)
    "copy-range": "fs",
    "dm-crypt": "fs",
    "flock": "fs",
    "fs-anon": "fs",
    "fs-cgroup": "fs",
    "fs-dev": "fs",
    "fs-ext4": "fs",
    "fs-fat32": "fs",
    "fs-overlay": "fs",
    "fs-squashfs": "fs",
    "fs-sys": "fs",
    "fs-tmpfs": "fs",
    "inotify": "fs",
    "mount": "fs",
    "open-flags": "fs",
    "pipe": "fs",
    "seek": "fs",
    "stat": "fs",
    "stat-abi": "fs",
    "statfs-abi": "fs",
    "storage-proto": "fs",
    "vfs": "fs",
    "xattr": "fs",
    # zfs (6)
    "elysia-zfs": "zfs",
    "elysia-zfs-cli": "zfs",
    "elysia-zfs-ioctl": "zfs",
    "elysia-zfs-simd": "zfs",
    "elysia-zfs": "zfs",
    "zcp": "zfs",
    "zfs-container-lease": "zfs",
    # net (9)
    "net-fw": "net",
    "net-msg": "net",
    "net-sockopt": "net",
    "net-unix": "net",
    "net-wg": "net",
    "rdma": "net",
    "rtl8126": "net",
    "socket-desc": "net",
    "wireless": "net",
    # drivers (16)
    "dmabuf-nvme": "drivers",
    "drm": "drivers",
    "drm-amd": "drivers",
    "drm-intel": "drivers",
    "drm-msm": "drivers",
    "elysia-nv-shim": "drivers",
    "input": "drivers",
    "iommu": "drivers",
    "linuxkpi": "drivers",
    "media": "drivers",
    "nvme": "drivers",
    "nvme-core": "drivers",
    "pci": "drivers",
    "platform": "drivers",
    "tty": "drivers",
    "usb": "drivers",
    # security (7)
    "bpf": "security",
    "bpf-jit": "security",
    "caps": "security",
    "cve-proofs": "security",
    "eac-lockdown": "security",
    "oci-sandbox": "security",
    "security": "security",
    # virt (7)
    "elysia-bhyve": "virt",
    "elysia-riscv64-virt": "virt",
    "nested-svm": "virt",
    "pvclock": "virt",
    "vbs": "virt",
    "vmm": "virt",
    "vmm-nested-multi": "virt",
}


@dataclass(frozen=True)
class CrateRename:
    old_path: str
    new_path: str
    old_pkg: str
    new_pkg: str
    is_workspace_member: bool
    is_fs_pilot: bool

    @property
    def old_ident(self) -> str:
        return self.old_pkg.replace("-", "_")

    @property
    def new_ident(self) -> str:
        return self.new_pkg.replace("-", "_")


def map_crate_name(old_pkg: str) -> str:
    """Compute canonical Elysia package name for `old_pkg`."""
    if old_pkg in PRESERVED_PKGS:
        return old_pkg
    if old_pkg == "libkernel-core":
        return "elysia-core"
    if old_pkg == "libkernel":
        return "elysia-lib"
    if old_pkg == "elysia-macros":
        return "elysia-macros"
    if old_pkg.startswith("libkernel-"):
        return old_pkg[len("libkernel-") :]
    if old_pkg.startswith("elysia-"):
        return "elysia-" + old_pkg[len("elysia-") :]
    return old_pkg


def map_crate_domain(new_pkg: str) -> str | None:
    """Return domain group for `new_pkg`, or None for top-level non-domain crates."""
    return CRATE_DOMAIN_MAP.get(new_pkg)


def map_crate_path(old_path: str, new_pkg: str, *, domain_grouped: bool = False) -> str:
    """Compute target repository path for `old_path`."""
    if old_path in PRESERVED_PATHS:
        return old_path
    if old_path == "libkernel":
        if domain_grouped:
            domain = CRATE_DOMAIN_MAP["elysia-lib"]
            return f"crates/{domain}/elysia-lib"
        return "crates/elysia-lib"
    if old_path == "elysia-macros":
        return "elysia-macros"
    if old_path.startswith("crates/"):
        if domain_grouped:
            domain = map_crate_domain(new_pkg)
            if domain is None:
                raise ValueError(
                    f"unmapped crate in CRATE_DOMAIN_MAP: {old_path!r} (new_pkg={new_pkg!r})"
                )
            return f"crates/{domain}/{new_pkg}"
        return f"crates/{new_pkg}"
    return old_path


def _discover_standalone_crates(repo_root: Path, member_set: set[str]) -> list[str]:
    """Find standalone crate manifests under `crates/*` and `crates/<domain>/*`."""
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        return []
    found: list[str] = []
    for entry in sorted(crates_dir.iterdir()):
        if not entry.is_dir():
            continue
        rel = entry.relative_to(repo_root).as_posix()
        if (entry / "Cargo.toml").is_file():
            if rel not in member_set:
                found.append(rel)
        elif entry.name in DOMAIN_GROUPS:
            for sub in sorted(entry.iterdir()):
                sub_rel = sub.relative_to(repo_root).as_posix()
                if sub.is_dir() and (sub / "Cargo.toml").is_file() and sub_rel not in member_set:
                    found.append(sub_rel)
    return found


def discover_renames(
    repo_root: Path,
    *,
    pilot_fs_only: bool = False,
    domain_grouped: bool = False,
    domains: frozenset[str] | None = None,
) -> list[CrateRename]:
    """Read `Cargo.toml` and `crates/` manifests to build the rename table."""
    if domains is not None:
        unknown = sorted(domains - set(DOMAIN_GROUPS))
        if unknown:
            raise ValueError(f"unknown domain group(s): {', '.join(unknown)}")
    root_cargo = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    members: list[str] = list(root_cargo.get("workspace", {}).get("members", ()))
    member_set = set(members)

    candidates: list[tuple[str, bool]] = [(m, True) for m in members]
    for rel in _discover_standalone_crates(repo_root, member_set):
        candidates.append((rel, False))

    renames: list[CrateRename] = []
    seen_new_pkgs: dict[str, str] = {}
    for rel, is_member in candidates:
        manifest = repo_root / rel / "Cargo.toml"
        if not manifest.is_file():
            continue
        pkg_data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        old_pkg = pkg_data.get("package", {}).get("name")
        if not old_pkg:
            continue
        new_pkg = old_pkg if rel in PRESERVED_PATHS else map_crate_name(old_pkg)
        new_path = map_crate_path(rel, new_pkg, domain_grouped=domain_grouped)
        if new_pkg in seen_new_pkgs and seen_new_pkgs[new_pkg] != old_pkg:
            raise ValueError(
                f"package name collision: {old_pkg!r} and {seen_new_pkgs[new_pkg]!r} both map to {new_pkg!r}"
            )
        seen_new_pkgs[new_pkg] = old_pkg
        is_fs_pilot = rel.startswith("crates/libkernel-fs-")
        if old_pkg == new_pkg and rel == new_path:
            continue
        if pilot_fs_only and not is_fs_pilot:
            continue
        if domains is not None:
            dom = map_crate_domain(new_pkg)
            if dom is None:
                if "core" not in domains:
                    continue
            elif dom not in domains:
                continue
        renames.append(
            CrateRename(
                old_path=rel,
                new_path=new_path,
                old_pkg=old_pkg,
                new_pkg=new_pkg,
                is_workspace_member=is_member,
                is_fs_pilot=is_fs_pilot,
            )
        )
    return sorted(renames, key=lambda r: (-len(r.old_pkg), r.old_pkg))


def _is_allowlisted(rel_path: str) -> bool:
    return any(tok in rel_path for tok in ALLOWLIST_PATH_SUBSTRINGS)


def _build_replacer(
    renames: list[CrateRename],
    *,
    is_cargo_toml: bool = False,
    is_rust_source: bool = False,
) -> tuple[re.Pattern[str], dict[str, str], dict[str, str]]:
    """Compile a single-pass regex keeping path, package, and ident maps separate.

    Top-level crates such as `libkernel` have `old_path == old_pkg == old_ident`
    while `new_path` (`crates/elysia-lib` or `crates/core/elysia-lib`),
    `new_pkg` (`elysia-lib`), and `new_ident` (`elysia_lib`) all differ. Mixing
    them into one dictionary silently overwrites earlier entries.
    """
    path_map: dict[str, str] = {}
    pkg_map: dict[str, str] = {}
    ident_map: dict[str, str] = {}
    for item in renames:
        if item.old_path != item.new_path:
            path_map[item.old_path] = item.new_path
        if item.old_pkg != item.new_pkg:
            pkg_map[item.old_pkg] = item.new_pkg
        if item.old_ident != item.new_ident:
            ident_map[item.old_ident] = item.new_ident

    if is_rust_source:
        tok_map = {**pkg_map, **ident_map}
    else:
        tok_map = {**ident_map, **pkg_map}

    qualified_paths = sorted((k for k in path_map if "/" in k), key=lambda s: (-len(s), s))
    bare_paths = sorted((k for k in path_map if "/" not in k), key=lambda s: (-len(s), s))
    tok_alts = "|".join(re.escape(k) for k in sorted(tok_map.keys(), key=lambda s: (-len(s), s)))

    branches: list[str] = [rf"(?P<url>{REMOTE_URL_RE.pattern})"]
    if is_cargo_toml and path_map:
        branches.append(r"(?P<members>\bmembers\s*=\s*\[[^\]]*\])")
        branches.append(r'(?P<path_prefix>\bpath\s*=\s*")(?P<path_raw>[^"]*)(?P<path_suffix>")')
    if qualified_paths:
        q_alts = "|".join(re.escape(k) for k in qualified_paths)
        branches.append(rf"(?<![A-Za-z0-9_-])(?P<qpath>{q_alts})(?![A-Za-z0-9_-])")
    if bare_paths:
        b_alts = "|".join(re.escape(k) for k in bare_paths)
        branches.append(rf"(?<![A-Za-z0-9_./:-])(?P<bpath>{b_alts})(?=/)")
    if tok_alts:
        branches.append(rf"(?<![A-Za-z0-9_-])(?P<tok>{tok_alts})(?![A-Za-z0-9_-])")

    return re.compile("|".join(branches)), path_map, tok_map


def _rewrite_cargo_path_value(
    raw: str,
    old_manifest_dir: str,
    new_manifest_dir: str,
    path_map: dict[str, str],
) -> str | None:
    """Return rewritten `path = "<raw>"` target, or None if unchanged."""
    if not raw or raw.startswith("/") or raw.endswith(".rs"):
        return None
    joined = posixpath.join(old_manifest_dir, raw) if old_manifest_dir else raw
    resolved = posixpath.normpath(joined)
    if resolved in path_map:
        new_target = path_map[resolved]
        rel = posixpath.relpath(new_target, new_manifest_dir) if new_manifest_dir else new_target
        return rel if rel != raw else None
    for old_dir in sorted(path_map.keys(), key=lambda s: (-len(s), s)):
        if resolved.startswith(old_dir + "/"):
            new_target = path_map[old_dir] + resolved[len(old_dir) :]
            rel = posixpath.relpath(new_target, new_manifest_dir) if new_manifest_dir else new_target
            return rel if rel != raw else None
    if old_manifest_dir != new_manifest_dir and raw.startswith(".."):
        rel = posixpath.relpath(resolved, new_manifest_dir) if new_manifest_dir else resolved
        return rel if rel != raw else None
    return None


def _replace_members_block(
    block: str,
    path_map: dict[str, str],
) -> tuple[str, int]:
    count = 0

    def sub_member(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group("m")
        if raw in path_map:
            count += 1
            return f'"{path_map[raw]}"'
        return match.group(0)

    return re.sub(r'"(?P<m>[^"]+)"', sub_member, block), count


def _replace_preserving_urls(
    text: str,
    pattern: re.Pattern[str],
    path_map: dict[str, str],
    tok_map: dict[str, str],
    *,
    old_manifest_dir: str = "",
    new_manifest_dir: str = "",
) -> tuple[str, int]:
    """Apply single-pass replacements while preserving git remote URLs."""
    count = 0
    groupindex = pattern.groupindex

    def sub(match: re.Match[str]) -> str:
        nonlocal count
        if match.group("url") is not None:
            return match.group(0)
        if "members" in groupindex and match.group("members") is not None:
            updated, n = _replace_members_block(match.group("members"), path_map)
            count += n
            return updated
        if "path_raw" in groupindex and match.group("path_raw") is not None:
            rewritten = _rewrite_cargo_path_value(
                match.group("path_raw"),
                old_manifest_dir,
                new_manifest_dir,
                path_map,
            )
            if rewritten is None:
                return match.group(0)
            count += 1
            return match.group("path_prefix") + rewritten + match.group("path_suffix")
        if "qpath" in groupindex and match.group("qpath") is not None:
            count += 1
            return path_map[match.group("qpath")]
        if "bpath" in groupindex and match.group("bpath") is not None:
            count += 1
            return path_map[match.group("bpath")]
        tok = match.group("tok")
        count += 1
        return tok_map[tok]

    return pattern.sub(sub, text), count


def _manifest_dirs(rel: str, path_map: dict[str, str], reverse_path_map: dict[str, str]) -> tuple[str, str]:
    """Return `(old_dir, new_dir)` for a `Cargo.toml` file in both dry-run and post-move apply."""
    cur_dir = posixpath.dirname(rel)
    if cur_dir in reverse_path_map:
        return reverse_path_map[cur_dir], cur_dir
    if cur_dir in path_map:
        return cur_dir, path_map[cur_dir]
    # Subdirectory inside a moved crate (e.g. `crates/elysia-zfs/fuzz/Cargo.toml`).
    for new_root in sorted(reverse_path_map.keys(), key=lambda s: (-len(s), s)):
        if cur_dir.startswith(new_root + "/"):
            return reverse_path_map[new_root] + cur_dir[len(new_root) :], cur_dir
    for old_root in sorted(path_map.keys(), key=lambda s: (-len(s), s)):
        if cur_dir.startswith(old_root + "/"):
            return cur_dir, path_map[old_root] + cur_dir[len(old_root) :]
    return cur_dir, cur_dir


def _tracked_files(repo_root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line for line in proc.stdout.splitlines() if line]


def run(
    repo_root: Path,
    *,
    apply: bool,
    pilot_fs_only: bool,
    domain_grouped: bool = False,
    domains: frozenset[str] | None = None,
) -> int:
    renames = discover_renames(
        repo_root,
        pilot_fs_only=pilot_fs_only,
        domain_grouped=domain_grouped,
        domains=domains,
    )
    if pilot_fs_only:
        scope_label = "fs-pilot"
    elif domains is not None:
        scope_label = "domains=" + ",".join(sorted(domains))
    else:
        scope_label = "full-workspace"
    layout_label = "domain-grouped" if domain_grouped else "flat"
    print(
        f"M10 rename planner ({scope_label}, {layout_label}): "
        f"{len(renames)} crate(s) queued (apply={apply})"
    )
    if not renames:
        print("Nothing to rename (already converged / idempotent no-op).")
        return 0

    for item in renames:
        kind = "workspace" if item.is_workspace_member else "standalone"
        print(f"  [{kind:10s}] {item.old_path} ({item.old_pkg}) -> {item.new_path} ({item.new_pkg})")

    pkg_pattern, path_map, pkg_tok_map = _build_replacer(renames, is_cargo_toml=False, is_rust_source=False)
    cargo_pattern, _, _ = _build_replacer(renames, is_cargo_toml=True, is_rust_source=False)
    rust_pattern, _, rust_tok_map = _build_replacer(renames, is_cargo_toml=False, is_rust_source=True)
    reverse_path_map = {new: old for old, new in path_map.items()}

    if apply:
        for item in renames:
            old_dir = repo_root / item.old_path
            new_dir = repo_root / item.new_path
            if item.old_path != item.new_path and old_dir.exists() and not new_dir.exists():
                new_dir.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(
                    ["git", "-C", str(repo_root), "mv", item.old_path, item.new_path],
                    check=True,
                )

    files_changed = 0
    replacements = 0
    for rel in _tracked_files(repo_root):
        if _is_allowlisted(rel):
            continue
        path = repo_root / rel
        if not path.is_file() or path.suffix not in SCAN_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        old_dir = ""
        new_dir = ""
        if path.name == "Cargo.toml":
            active_pattern, active_tok_map = cargo_pattern, pkg_tok_map
            old_dir, new_dir = _manifest_dirs(rel, path_map, reverse_path_map)
        elif path.suffix == ".rs":
            active_pattern, active_tok_map = rust_pattern, rust_tok_map
        else:
            active_pattern, active_tok_map = pkg_pattern, pkg_tok_map
        updated, count = _replace_preserving_urls(
            text,
            active_pattern,
            path_map,
            active_tok_map,
            old_manifest_dir=old_dir,
            new_manifest_dir=new_dir,
        )
        if count > 0:
            files_changed += 1
            replacements += count
            if apply:
                path.write_text(updated, encoding="utf-8")

    mode = "APPLIED" if apply else "DRY-RUN"
    print(f"{mode}: {files_changed} file(s), {replacements} replacement(s) across {len(renames)} crate(s).")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to repository root",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Report planned changes without writing (default)")
    mode.add_argument("--apply", action="store_true", help="Apply git mv and token replacements in place")
    parser.add_argument(
        "--pilot-fs-only",
        action="store_true",
        help="Restrict renames strictly to crates/libkernel-fs-* (or crates/fs/fs-* with --domain-grouped)",
    )
    parser.add_argument(
        "--domain-grouped",
        action="store_true",
        help="Place crates under domain subdirectories crates/{core,sched,fs,zfs,net,drivers,security,virt}/",
    )
    parser.add_argument(
        "--domains",
        type=str,
        default=None,
        help="Comma-separated subset of domain groups to migrate (e.g. fs,zfs,sched,security,virt)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    domains = (
        frozenset(d.strip() for d in args.domains.split(",") if d.strip())
        if args.domains
        else None
    )
    return run(
        args.repo_root.resolve(),
        apply=args.apply,
        pilot_fs_only=args.pilot_fs_only,
        domain_grouped=args.domain_grouped,
        domains=domains,
    )


if __name__ == "__main__":
    raise SystemExit(main())
