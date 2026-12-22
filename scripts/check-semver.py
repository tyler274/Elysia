#!/usr/bin/env python3
"""Validate SemVer 2.0.0 format, monotonicity vs prior git tag, and bump guidance.

Usage:
  python3 -W error -B scripts/check-semver.py [--manifest crates/kernel/Cargo.toml] [--tag vX.Y.Z]
  python3 -W error -B scripts/check-semver.py --self-test

Checks:
  1. `[package].version` in the target `Cargo.toml` is a valid SemVer 2.0.0 string.
  2. If `--tag` is supplied (e.g. from a GitHub Release event), the tag matches
     `v<version>` exactly.
  3. Compares `<version>` against the highest valid SemVer `v*` git tag (or
     `--prev-version`) and fails if `<version>` regresses below it. If equal,
     allows only when `--allow-equal` is passed (for non-release PRs).
  4. Prints Conventional Commit bump guidance (`feat!`/`BREAKING CHANGE` -> major,
     `feat` -> minor, `fix`/`perf`/`refactor` -> patch) based on commits since
     the previous tag.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import sys
import tomllib

# Official SemVer 2.0.0 grammar.
SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<prerelease>(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+(?P<buildmetadata>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()
    build: str = ""

    @classmethod
    def parse(cls, raw: str) -> "SemVer":
        text = raw.strip()
        m = SEMVER_RE.match(text)
        if not m:
            raise ValueError(f"invalid SemVer 2.0.0 version: {raw!r}")
        pre_raw = m.group("prerelease")
        pre = tuple(pre_raw.split(".")) if pre_raw else ()
        return cls(
            major=int(m.group("major")),
            minor=int(m.group("minor")),
            patch=int(m.group("patch")),
            prerelease=pre,
            build=m.group("buildmetadata") or "",
        )

    def _compare_pre(self, other: "SemVer") -> int:
        # Per SemVer 2.0.0 §11.3: a release has higher precedence than a pre-release.
        if not self.prerelease and not other.prerelease:
            return 0
        if not self.prerelease:
            return 1
        if not other.prerelease:
            return -1
        for a, b in zip(self.prerelease, other.prerelease):
            if a == b:
                continue
            a_num = a.isdigit()
            b_num = b.isdigit()
            if a_num and b_num:
                return -1 if int(a) < int(b) else 1
            if a_num != b_num:
                return -1 if a_num else 1
            return -1 if a < b else 1
        if len(self.prerelease) == len(other.prerelease):
            return 0
        return -1 if len(self.prerelease) < len(other.prerelease) else 1

    def compare(self, other: "SemVer") -> int:
        for field in ("major", "minor", "patch"):
            a, b = getattr(self, field), getattr(other, field)
            if a != b:
                return -1 if a < b else 1
        return self._compare_pre(other)

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            base += "-" + ".".join(self.prerelease)
        if self.build:
            base += "+" + self.build
        return base


def read_cargo_version(manifest: Path) -> str:
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    version = data.get("package", {}).get("version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError(f"missing [package].version in {manifest}")
    return version.strip()


def find_latest_tag(repo: Path, exclude_tag: str | None = None) -> tuple[str, SemVer] | None:
    res = subprocess.run(
        ["git", "-C", str(repo), "tag", "--list", "v*"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return None
    best: tuple[str, SemVer] | None = None
    for line in res.stdout.splitlines():
        tag = line.strip()
        if not tag or (exclude_tag and tag == exclude_tag):
            continue
        try:
            ver = SemVer.parse(tag[1:])
        except ValueError:
            continue
        if best is None or ver.compare(best[1]) > 0:
            best = (tag, ver)
    return best


def suggest_bump_from_commits(subjects: list[str]) -> str:
    bump = "none"
    rank = {"none": 0, "patch": 1, "minor": 2, "major": 3}
    for subj in subjects:
        s = subj.strip()
        if re.match(r"^[a-z]+(\([^)]*\))?!:", s) or "BREAKING CHANGE" in s:
            cand = "major"
        elif re.match(r"^feat(\([^)]*\))?:", s):
            cand = "minor"
        elif re.match(r"^(fix|perf|refactor)(\([^)]*\))?:", s):
            cand = "patch"
        else:
            cand = "none"
        if rank[cand] > rank[bump]:
            bump = cand
    return bump


def _commits_since(repo: Path, ref: str | None) -> list[str]:
    cmd = ["git", "-C", str(repo), "log", "--format=%s"]
    cmd.append(f"{ref}..HEAD" if ref else "-n")
    if not ref:
        cmd.append("20")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        return []
    return [ln for ln in res.stdout.splitlines() if ln.strip()]


def run_self_test() -> int:
    # SemVer 2.0.0 parsing & ordering checks.
    assert SemVer.parse("0.1.0-alpha.1").compare(SemVer.parse("0.1.0-alpha.2")) < 0
    assert SemVer.parse("0.1.0-alpha.2").compare(SemVer.parse("0.1.0-alpha.10")) < 0
    assert SemVer.parse("0.1.0-alpha.2").compare(SemVer.parse("0.1.0")) < 0
    assert SemVer.parse("1.0.0+build.1").compare(SemVer.parse("1.0.0+build.2")) == 0
    assert SemVer.parse("1.2.3").compare(SemVer.parse("1.10.0")) < 0
    for bad in ("", "01.0.0", "1.0", "v1.0.0", "1.0.0-alpha..1", "1.0.0-01"):
        try:
            SemVer.parse(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected rejection for invalid SemVer {bad!r}")
    assert suggest_bump_from_commits(["docs: tweak readme"]) == "none"
    assert suggest_bump_from_commits(["fix(sched): handle empty mask"]) == "patch"
    assert suggest_bump_from_commits(["fix: a", "feat(atg): add bound"]) == "minor"
    assert suggest_bump_from_commits(["feat!: drop legacy alias"]) == "major"
    assert suggest_bump_from_commits(["chore: api change\nBREAKING CHANGE: abi"]) == "major"
    print("check-semver self-test: ok (all assertions passed)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Validate SemVer 2.0.0 monotonicity and release tag parity"
    )
    ap.add_argument("--manifest", default="crates/kernel/Cargo.toml")
    ap.add_argument("--repo", default=".")
    ap.add_argument(
        "--tag",
        default=None,
        help="Release tag to verify against Cargo.toml (expected v<version>)",
    )
    ap.add_argument("--prev-version", default=None, help="Override previous version baseline")
    ap.add_argument(
        "--allow-equal",
        action="store_true",
        help="Allow version equal to previous tag (non-release PRs)",
    )
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    manifest = Path(args.manifest)
    raw_ver = read_cargo_version(manifest)
    current = SemVer.parse(raw_ver)

    if args.tag is not None:
        expected_tag = f"v{current}"
        if args.tag != expected_tag:
            print(
                f"error: release tag {args.tag!r} does not match Cargo.toml version ({expected_tag!r})",
                file=sys.stderr,
            )
            return 1

    prev_tag: str | None = None
    prev: SemVer | None = None
    if args.prev_version is not None:
        prev = SemVer.parse(args.prev_version)
        prev_tag = f"v{prev}"
    else:
        found = find_latest_tag(Path(args.repo), exclude_tag=args.tag)
        if found is not None:
            prev_tag, prev = found

    if prev is not None:
        cmp = current.compare(prev)
        if cmp < 0:
            print(
                f"error: Cargo.toml version {current} regresses below previous tag {prev_tag} ({prev})",
                file=sys.stderr,
            )
            return 1
        if cmp == 0 and not args.allow_equal:
            print(
                f"error: Cargo.toml version {current} matches previous tag {prev_tag}; bump version before release",
                file=sys.stderr,
            )
            return 1

    subjects = _commits_since(Path(args.repo), prev_tag if prev is not None else None)
    suggested = suggest_bump_from_commits(subjects)
    baseline_note = f" (previous tag: {prev_tag})" if prev_tag else " (no prior SemVer v* tag)"
    print(f"check-semver: ok — version={current}{baseline_note}, suggested_bump={suggested}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
