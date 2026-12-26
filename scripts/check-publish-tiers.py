#!/usr/bin/env python3
"""Pure-stdlib validator for docs/release/elysia-publish-tiers.toml.

Verifies that:
1. Every transitive internal dependency of crates/kernel/Cargo.toml is listed.
2. There are zero cycles and every internal dependency sits strictly in an earlier tier.
3. Proposed crates.io package names are unique and prefixed with `elysia`.
4. Declared totals match the manifest entries.

Usage:
  python3 -W error -B scripts/check-publish-tiers.py
  python3 -W error -B scripts/check-publish-tiers.py --self-test
"""

from __future__ import annotations

import argparse
from collections import deque
from pathlib import Path
import sys
import tempfile
import tomllib


def _iter_dep_tables(data: dict) -> list[dict]:
    tables: list[dict] = []
    for section in ("dependencies", "build-dependencies"):
        tbl = data.get(section)
        if isinstance(tbl, dict):
            tables.append(tbl)
    for tdata in data.get("target", {}).values():
        if isinstance(tdata, dict):
            for section in ("dependencies", "build-dependencies"):
                tbl = tdata.get(section)
                if isinstance(tbl, dict):
                    tables.append(tbl)
    return tables


def _compute_closure(root: Path, root_crate: str) -> tuple[dict[str, list[str]], list[str]]:
    ws = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    ws_members = ws.get("workspace", {}).get("members", [])
    ws_deps = ws.get("workspace", {}).get("dependencies", {})

    pkg_by_name: dict[str, tuple[str, dict]] = {}
    pkg_by_dir: dict[str, str] = {}

    for pat in ws_members:
        for p in sorted(root.glob(pat)):
            ct = p / "Cargo.toml"
            if not ct.is_file():
                continue
            data = tomllib.loads(ct.read_text(encoding="utf-8"))
            pkg = data.get("package", {})
            if "name" not in pkg:
                continue
            name = pkg["name"]
            rel = p.relative_to(root).as_posix()
            pkg_by_name[name] = (rel, data)
            pkg_by_dir[rel] = name

    def load_by_path(abs_path: Path) -> str | None:
        p = abs_path.resolve()
        rel = p.relative_to(root.resolve()).as_posix()
        if rel in pkg_by_dir:
            return pkg_by_dir[rel]
        ct = p / "Cargo.toml"
        if not ct.is_file():
            return None
        data = tomllib.loads(ct.read_text(encoding="utf-8"))
        pkg = data.get("package", {})
        if "name" not in pkg:
            return None
        name = pkg["name"]
        pkg_by_name[name] = (rel, data)
        pkg_by_dir[rel] = name
        return name

    errors: list[str] = []
    if root_crate not in pkg_by_name:
        return {}, [f"root crate {root_crate!r} not found in workspace"]

    edges: dict[str, list[str]] = {}
    visited: set[str] = set()
    queue: deque[str] = deque([root_crate])
    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        rel, data = pkg_by_name[cur]
        crate_dir = root / rel
        deps: set[str] = set()
        for table in _iter_dep_tables(data):
            for dep_key, spec in table.items():
                is_ws = isinstance(spec, dict) and spec.get("workspace") is True
                resolved = ws_deps.get(dep_key, {}) if is_ws else spec
                base = root if is_ws else crate_dir
                if isinstance(resolved, dict) and "path" in resolved:
                    tname = load_by_path(base / resolved["path"])
                    if tname is None:
                        errors.append(f"{cur}: unresolved path dep {dep_key}")
                    else:
                        deps.add(tname)
        edges[cur] = sorted(deps)
        for d in deps:
            if d not in visited:
                queue.append(d)

    return edges, errors


def verify_manifest(root: Path, manifest_path: Path) -> list[str]:
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if data.get("schema") != "elysia-publish-tiers/v1":
        errors.append(f"unexpected schema: {data.get('schema')!r}")
    root_crate = data.get("root_crate", "elysia")
    entries = data.get("crate", [])
    if not isinstance(entries, list) or not entries:
        return ["manifest contains no [[crate]] entries"]

    by_name: dict[str, dict] = {}
    seen_io: set[str] = set()
    tiers_seen: set[int] = set()

    for entry in entries:
        name = entry.get("name", "")
        io_name = entry.get("crates_io_name", "")
        tier = entry.get("tier")
        if not name or name in by_name:
            errors.append(f"duplicate or empty crate name: {name!r}")
            continue
        if not io_name or not io_name.startswith("elysia"):
            errors.append(f"{name}: crates_io_name {io_name!r} must start with 'elysia'")
        if io_name in seen_io:
            errors.append(f"{name}: duplicate crates_io_name {io_name!r}")
        if not isinstance(tier, int) or tier < 0:
            errors.append(f"{name}: invalid tier {tier!r}")
        else:
            tiers_seen.add(tier)
        seen_io.add(io_name)
        by_name[name] = entry

    if data.get("total_crates") != len(by_name):
        errors.append(f"total_crates={data.get('total_crates')} != {len(by_name)}")
    if tiers_seen and data.get("total_tiers") != max(tiers_seen) + 1:
        errors.append(f"total_tiers={data.get('total_tiers')} != {max(tiers_seen) + 1}")

    for name, entry in sorted(by_name.items()):
        t = entry.get("tier", -1)
        for dep in entry.get("internal_deps", []):
            if dep not in by_name:
                errors.append(f"{name}: internal_dep {dep!r} missing from manifest")
            elif by_name[dep].get("tier", -1) >= t:
                errors.append(
                    f"{name} (tier {t}): dep {dep!r} must be in an earlier tier (got {by_name[dep].get('tier')})"
                )

    edges, closure_errors = _compute_closure(root, root_crate)
    errors.extend(closure_errors)
    if edges:
        missing = sorted(set(edges) - set(by_name))
        extra = sorted(set(by_name) - set(edges))
        if missing:
            errors.append(f"missing crates from transitive closure: {missing}")
        if extra:
            errors.append(f"extra crates not in transitive closure: {extra}")
        for name in sorted(set(edges) & set(by_name)):
            want = sorted(edges[name])
            got = sorted(by_name[name].get("internal_deps", []))
            if want != got:
                errors.append(f"{name}: internal_deps mismatch want={want} got={got}")

    return errors


def self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "crates" / "leaf").mkdir(parents=True)
        (root / "crates" / "app").mkdir(parents=True)
        (root / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["crates/leaf", "crates/app"]\n'
            '[workspace.dependencies]\nleaf = { path = "crates/leaf" }\n',
            encoding="utf-8",
        )
        (root / "crates" / "leaf" / "Cargo.toml").write_text(
            '[package]\nname = "leaf"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )
        (root / "crates" / "app" / "Cargo.toml").write_text(
            '[package]\nname = "elysia"\nversion = "0.1.0"\n'
            '[dependencies]\nleaf = { workspace = true }\n',
            encoding="utf-8",
        )
        good = root / "tiers.toml"
        good.write_text(
            'schema = "elysia-publish-tiers/v1"\n'
            'root_crate = "elysia"\n'
            'total_crates = 2\ntotal_tiers = 2\n'
            '[[crate]]\nname = "leaf"\ncrates_io_name = "elysia-leaf"\ntier = 0\ninternal_deps = []\n'
            '[[crate]]\nname = "elysia"\ncrates_io_name = "elysia"\ntier = 1\ninternal_deps = ["leaf"]\n',
            encoding="utf-8",
        )
        assert verify_manifest(root, good) == []

        bad = root / "bad.toml"
        bad.write_text(
            'schema = "elysia-publish-tiers/v1"\n'
            'root_crate = "elysia"\n'
            'total_crates = 2\ntotal_tiers = 1\n'
            '[[crate]]\nname = "leaf"\ncrates_io_name = "leaf"\ntier = 0\ninternal_deps = []\n'
            '[[crate]]\nname = "elysia"\ncrates_io_name = "elysia"\ntier = 0\ninternal_deps = ["leaf"]\n',
            encoding="utf-8",
        )
        errs = verify_manifest(root, bad)
        assert any("must start with 'elysia'" in e for e in errs), errs
        assert any("earlier tier" in e for e in errs), errs

    print("check-publish-tiers --self-test: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument(
        "--manifest", type=Path, default=Path("docs/release/elysia-publish-tiers.toml")
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()

    root = args.root.resolve()
    manifest = args.manifest if args.manifest.is_absolute() else root / args.manifest
    errors = verify_manifest(root, manifest)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"check-publish-tiers: FAIL ({len(errors)} error(s))", file=sys.stderr)
        return 1
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    print(
        f"check-publish-tiers: OK (crates={data['total_crates']}, tiers={data['total_tiers']}, cycles=0)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
