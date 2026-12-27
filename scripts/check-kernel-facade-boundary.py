#!/usr/bin/env python3
"""Monotonic thinness ratchet for crates/kernel/src (elysian-kernel-facade-ratchet/v1).

Measures non-wiring implementation mass and atomic concurrency references inside
`crates/kernel/src/**/*.rs` using Python stdlib only:
- `rs_files`: total `.rs` source files under `crates/kernel/src/`
- `total_lines`: total lines across `crates/kernel/src/**/*.rs`
- `non_wiring_lines`: lines excluding `src/lib.rs`, `src/main.rs`, and `src/arch/**`
- `atomic_refs`: `Atomic*` type occurrences across `crates/kernel/src/**/*.rs`
- `ordering_refs`: `Ordering::{Relaxed,Acquire,Release,AcqRel,SeqCst}` occurrences

In `--check` mode (default), exits non-zero if any metric exceeds the committed
cap in `formal/kernel-facade-ratchet.json`. In `--update` mode, tightens caps
downward only (never raises a cap).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

SCHEMA = "elysian-kernel-facade-ratchet/v1"
METRICS = (
    "rs_files",
    "total_lines",
    "non_wiring_lines",
    "atomic_refs",
    "ordering_refs",
)
ATOMIC_RE = re.compile(
    r"\bAtomic(?:Bool|I8|I16|I32|I64|Isize|U8|U16|U32|U64|Usize|Ptr)\b"
)
ORDERING_RE = re.compile(r"\bOrdering::(?:Relaxed|Acquire|Release|AcqRel|SeqCst)\b")


def is_wiring_file(rel_posix: str) -> bool:
    """Return True for thin facade/entrypoint/arch-wiring paths."""
    return rel_posix in ("lib.rs", "main.rs") or rel_posix.startswith("arch/")


def measure_kernel_src(repo_root: Path) -> dict[str, int]:
    """Measure thinness metrics under ``<repo_root>/crates/kernel/src``."""
    ksrc = repo_root / "crates" / "kernel" / "src"
    if not ksrc.is_dir():
        raise FileNotFoundError(f"missing kernel source directory: {ksrc}")

    counts = {key: 0 for key in METRICS}
    for path in sorted(ksrc.rglob("*.rs")):
        if not path.is_file():
            continue
        rel = path.relative_to(ksrc).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        line_count = len(text.splitlines())
        counts["rs_files"] += 1
        counts["total_lines"] += line_count
        if not is_wiring_file(rel):
            counts["non_wiring_lines"] += line_count
        counts["atomic_refs"] += len(ATOMIC_RE.findall(text))
        counts["ordering_refs"] += len(ORDERING_RE.findall(text))
    return counts


def load_baseline(manifest_path: Path) -> tuple[dict[str, int], list[str]]:
    """Load and validate baseline JSON. Returns (caps, errors)."""
    if not manifest_path.is_file():
        return {}, [f"manifest missing: {manifest_path}"]
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {}, [f"invalid JSON in {manifest_path}: {exc}"]
    if not isinstance(data, dict):
        return {}, ["manifest root must be a JSON object"]
    if data.get("schema") != SCHEMA:
        return {}, [f"unexpected schema {data.get('schema')!r} (expected {SCHEMA!r})"]
    raw_caps = data.get("max")
    if not isinstance(raw_caps, dict):
        return {}, ["manifest must contain a 'max' object"]

    caps: dict[str, int] = {}
    errors: list[str] = []
    for key in METRICS:
        val = raw_caps.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            errors.append(f"max.{key} must be a non-negative integer")
        else:
            caps[key] = val
    return caps, errors


def check_against_baseline(
    actual: dict[str, int], caps: dict[str, int]
) -> tuple[list[str], list[str]]:
    """Compare actual metrics against caps. Returns (violations, improvements)."""
    violations: list[str] = []
    improvements: list[str] = []
    for key in METRICS:
        cur = actual[key]
        cap = caps[key]
        if cur > cap:
            violations.append(f"{key}: {cur} exceeds cap {cap} (+{cur - cap})")
        elif cur < cap:
            improvements.append(f"{key}: {cur} < cap {cap} (-{cap - cur})")
    return violations, improvements


def write_baseline(manifest_path: Path, max_vals: dict[str, int]) -> None:
    """Write formatted baseline JSON manifest."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": SCHEMA,
        "scope": "crates/kernel/src/**/*.rs",
        "wiring_excluded_from_non_wiring_lines": [
            "src/lib.rs",
            "src/main.rs",
            "src/arch/**",
        ],
        "max": {key: max_vals[key] for key in METRICS},
    }
    manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def run_self_test() -> int:
    """Run in-process self-tests in an isolated temporary directory."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ksrc = root / "crates" / "kernel" / "src"
        (ksrc / "arch" / "x86_64").mkdir(parents=True)
        (ksrc / "drivers").mkdir(parents=True)
        (ksrc / "lib.rs").write_text("pub mod facade {}\n", encoding="utf-8")
        (ksrc / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (ksrc / "arch" / "x86_64" / "boot.rs").write_text(
            "pub fn boot() {}\n", encoding="utf-8"
        )
        (ksrc / "drivers" / "foo.rs").write_text(
            "static X: AtomicU64 = AtomicU64::new(0);\n"
            "fn f() { X.load(Ordering::Acquire); }\n"
            "// cmp Ordering::Equal must not be counted\n",
            encoding="utf-8",
        )
        manifest = root / "formal" / "kernel-facade-ratchet.json"
        actual = measure_kernel_src(root)
        assert actual == {
            "rs_files": 4,
            "total_lines": 6,
            "non_wiring_lines": 3,
            "atomic_refs": 2,
            "ordering_refs": 1,
        }, f"unexpected measurement: {actual}"

        write_baseline(manifest, actual)
        caps, errs = load_baseline(manifest)
        assert not errs, f"unexpected load errors: {errs}"
        viols, imps = check_against_baseline(actual, caps)
        assert not viols and not imps, f"expected clean check: {viols}, {imps}"

        # Regression in non-wiring driver code must fail.
        (ksrc / "drivers" / "bar.rs").write_text("pub fn bar() {}\n", encoding="utf-8")
        regressed = measure_kernel_src(root)
        viols, _ = check_against_baseline(regressed, caps)
        assert any(v.startswith("rs_files:") for v in viols), viols
        assert any(v.startswith("non_wiring_lines:") for v in viols), viols

        # Extraction reducing driver code must pass with improvement notes.
        (ksrc / "drivers" / "bar.rs").unlink()
        (ksrc / "drivers" / "foo.rs").write_text("pub fn shim() {}\n", encoding="utf-8")
        shrunk = measure_kernel_src(root)
        viols, imps = check_against_baseline(shrunk, caps)
        assert not viols, f"expected pass after shrink: {viols}"
        assert any(i.startswith("non_wiring_lines:") for i in imps), imps
        assert any(i.startswith("atomic_refs:") for i in imps), imps
        assert any(i.startswith("ordering_refs:") for i in imps), imps

    print("kernel-facade-boundary self-test: OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check monotonic kernel thinness ratchet for crates/kernel/src."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Ratchet JSON path (default: <repo-root>/formal/kernel-facade-ratchet.json).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify against baseline (default).")
    mode.add_argument("--update", action="store_true", help="Tighten baseline caps downward.")
    mode.add_argument("--self-test", action="store_true", help="Run built-in self-tests.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    repo_root = args.repo_root.resolve()
    manifest_path = (
        args.manifest or (repo_root / "formal" / "kernel-facade-ratchet.json")
    ).resolve()
    actual = measure_kernel_src(repo_root)

    if args.update:
        if manifest_path.is_file():
            caps, errs = load_baseline(manifest_path)
            if errs:
                for err in errs:
                    print(f"ERROR: {err}", file=sys.stderr)
                return 1
            violations, _ = check_against_baseline(actual, caps)
            if violations:
                for v in violations:
                    print(f"ERROR: refusing to raise cap ({v})", file=sys.stderr)
                return 1
            next_caps = {key: min(actual[key], caps[key]) for key in METRICS}
        else:
            next_caps = dict(actual)
        write_baseline(manifest_path, next_caps)
        if args.json:
            print(json.dumps({"status": "updated", "max": next_caps}, indent=2))
        else:
            print(f"kernel-facade-boundary: updated {manifest_path} -> {next_caps}")
        return 0

    caps, errs = load_baseline(manifest_path)
    if errs:
        for err in errs:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    violations, improvements = check_against_baseline(actual, caps)
    if args.json:
        print(
            json.dumps(
                {
                    "status": "failed" if violations else "ok",
                    "actual": actual,
                    "max": caps,
                    "violations": violations,
                    "improvements": improvements,
                },
                indent=2,
            )
        )
    elif violations:
        for v in violations:
            print(f"ERROR: kernel-facade-boundary: {v}", file=sys.stderr)
        print(
            "ERROR: move new subsystem logic/atomics into crates/<domain>/<crate>/ "
            "instead of growing crates/kernel/src/.",
            file=sys.stderr,
        )
    else:
        print(
            "kernel-facade-boundary: OK "
            f"(rs_files={actual['rs_files']}/{caps['rs_files']}, "
            f"total_lines={actual['total_lines']}/{caps['total_lines']}, "
            f"non_wiring_lines={actual['non_wiring_lines']}/{caps['non_wiring_lines']}, "
            f"atomic_refs={actual['atomic_refs']}/{caps['atomic_refs']}, "
            f"ordering_refs={actual['ordering_refs']}/{caps['ordering_refs']})"
        )
        for imp in improvements:
            print(
                f"NOTE: improved {imp}; run scripts/check-kernel-facade-boundary.py --update to lock in."
            )

    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
