#!/usr/bin/env python3
"""Idempotent M10 workspace rename planner/applier: Moss/libkernel-* -> Elysia.

Generates and optionally applies the 1-to-1 crate rename plan described in
`docs/M10_ELYSIA_RENAME_PLAN.md`. Preserves git remote URLs
(`github.com/tyler274/moss-kernel`) and historical `CHANGELOG.md` files.

Usage:
  scripts/rename-to-elysia.py --dry-run
  scripts/rename-to-elysia.py --dry-run --pilot-fs-only
  scripts/rename-to-elysia.py --apply --pilot-fs-only
  scripts/rename-to-elysia.py --apply
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ALLOWLIST_PATH_SUBSTRINGS: tuple[str, ...] = (
    "CHANGELOG.md",
    "docs/M10_ELYSIA_RENAME_PLAN.md",
    "scripts/rename-to-elysia.py",
    "scripts/check-no-moss-refs.sh",
    ".git/",
    "target/",
)

REMOTE_URL_RE = re.compile(r"github\.com[:/]tyler274/moss-kernel(?:\.git)?")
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
    if old_pkg == "libkernel-core":
        return "elysia-core"
    if old_pkg == "libkernel":
        return "elysia-lib"
    if old_pkg == "moss-macros":
        return "elysia-macros"
    if old_pkg.startswith("libkernel-"):
        return old_pkg[len("libkernel-") :]
    if old_pkg.startswith("moss-"):
        return "elysia-" + old_pkg[len("moss-") :]
    return old_pkg


def map_crate_path(old_path: str, new_pkg: str) -> str:
    """Compute target repository path for `old_path`."""
    if old_path == "libkernel":
        return "crates/elysia-lib"
    if old_path == "moss-macros":
        return "elysia-macros"
    if old_path.startswith("crates/"):
        return f"crates/{new_pkg}"
    return old_path


def discover_renames(repo_root: Path, *, pilot_fs_only: bool = False) -> list[CrateRename]:
    """Read `Cargo.toml` and `crates/*/Cargo.toml` to build the rename table."""
    root_cargo = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    members: list[str] = list(root_cargo.get("workspace", {}).get("members", ()))
    member_set = set(members)

    candidates: list[tuple[str, bool]] = [(m, True) for m in members]
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for entry in sorted(crates_dir.iterdir()):
            rel = entry.relative_to(repo_root).as_posix()
            if entry.is_dir() and (entry / "Cargo.toml").is_file() and rel not in member_set:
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
        new_pkg = map_crate_name(old_pkg)
        new_path = map_crate_path(rel, new_pkg)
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
    while `new_path` (`crates/elysia-lib`), `new_pkg` (`elysia-lib`), and
    `new_ident` (`elysia_lib`) all differ. Mixing them into one dictionary
    silently overwrites earlier entries.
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
    all_paths = sorted(path_map.keys(), key=lambda s: (-len(s), s))
    tok_alts = "|".join(re.escape(k) for k in sorted(tok_map.keys(), key=lambda s: (-len(s), s)))

    branches: list[str] = [rf"(?P<url>{REMOTE_URL_RE.pattern})"]
    if is_cargo_toml and all_paths:
        branches.append(r"(?P<members>\bmembers\s*=\s*\[[^\]]*\])")
        path_alts = "|".join(re.escape(k) for k in all_paths)
        branches.append(
            rf"(?P<path_prefix>\bpath\s*=\s*\"(?:\.\./)*)(?P<path_val>{path_alts})(?P<path_suffix>(?:/[^\"]*)?\")"
        )
    if qualified_paths:
        q_alts = "|".join(re.escape(k) for k in qualified_paths)
        branches.append(rf"(?<![A-Za-z0-9_-])(?P<qpath>{q_alts})(?![A-Za-z0-9_-])")
    if bare_paths:
        b_alts = "|".join(re.escape(k) for k in bare_paths)
        branches.append(rf"(?<![A-Za-z0-9_./:-])(?P<bpath>{b_alts})(?=/)")
    if tok_alts:
        branches.append(rf"(?<![A-Za-z0-9_-])(?P<tok>{tok_alts})(?![A-Za-z0-9_-])")

    return re.compile("|".join(branches)), path_map, tok_map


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
        if "path_val" in groupindex and match.group("path_val") is not None:
            count += 1
            return (
                match.group("path_prefix")
                + path_map[match.group("path_val")]
                + match.group("path_suffix")
            )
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


def _tracked_files(repo_root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line for line in proc.stdout.splitlines() if line]


def run(repo_root: Path, *, apply: bool, pilot_fs_only: bool) -> int:
    renames = discover_renames(repo_root, pilot_fs_only=pilot_fs_only)
    scope_label = "fs-pilot" if pilot_fs_only else "full-workspace"
    print(f"M10 rename planner ({scope_label}): {len(renames)} crate(s) queued (apply={apply})")
    if not renames:
        print("Nothing to rename (already converged / idempotent no-op).")
        return 0

    for item in renames:
        kind = "workspace" if item.is_workspace_member else "standalone"
        print(f"  [{kind:10s}] {item.old_path} ({item.old_pkg}) -> {item.new_path} ({item.new_pkg})")

    pkg_pattern, path_map, pkg_tok_map = _build_replacer(renames, is_cargo_toml=False, is_rust_source=False)
    cargo_pattern, _, _ = _build_replacer(renames, is_cargo_toml=True, is_rust_source=False)
    rust_pattern, _, rust_tok_map = _build_replacer(renames, is_cargo_toml=False, is_rust_source=True)

    if apply:
        for item in renames:
            old_dir = repo_root / item.old_path
            new_dir = repo_root / item.new_path
            if old_dir.exists() and not new_dir.exists():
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
        if path.name == "Cargo.toml":
            active_pattern, active_tok_map = cargo_pattern, pkg_tok_map
        elif path.suffix == ".rs":
            active_pattern, active_tok_map = rust_pattern, rust_tok_map
        else:
            active_pattern, active_tok_map = pkg_pattern, pkg_tok_map
        updated, count = _replace_preserving_urls(text, active_pattern, path_map, active_tok_map)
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
        help="Restrict renames strictly to crates/libkernel-fs-* -> crates/fs-*",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    return run(args.repo_root.resolve(), apply=args.apply, pilot_fs_only=args.pilot_fs_only)


if __name__ == "__main__":
    raise SystemExit(main())
