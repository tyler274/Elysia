#!/usr/bin/env python3
"""Independent 4-filesystem Purple-Team conformance gate (DAB-1399, DAB-1213).

Covers crash-chaos, dm-flakey power-loss replay, concurrent multi-FS Purple-Team
harnesses, and xfstests release conformance tracking across:
  - elysia-zfs
  - fs-xfs
  - fs-f2fs      (pending merge of Elysia#175)
  - fs-bcachefs  (pending Track 78A)

Uses argv lists with shell=False exclusively. Never fabricates pass counts for
filesystems or KVM xfstests groups that have not executed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "4fs-conformance-baseline/v1"
FOUR_FILESYSTEMS = ("elysia-zfs", "fs-xfs", "fs-f2fs", "fs-bcachefs")
PROFILES = ("host_pt_chaos", "dm_flakey_replay", "concurrent_mt_pt", "kvm_xfstests")
DM_FLAKEY_MODES = ("drop_writes", "error_writes", "corrupt_bio_byte", "torn_flush")
ALLOWED_STATUSES = (
    "executed",
    "pending_pr_merge",
    "pending_track",
    "pending_kvm_rootfs",
    "hardware_blocked",
)


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def validate_filesystems(items: list[str]) -> list[str]:
    if not items:
        raise ValueError("at least one filesystem is required")
    out: list[str] = []
    seen: set[str] = set()
    for fs in items:
        if fs not in FOUR_FILESYSTEMS:
            raise ValueError(f"unsupported filesystem {fs!r}; allowed={FOUR_FILESYSTEMS}")
        if fs not in seen:
            seen.add(fs)
            out.append(fs)
    return out


def validate_profiles(items: list[str]) -> list[str]:
    if not items:
        raise ValueError("at least one profile is required")
    out: list[str] = []
    seen: set[str] = set()
    for prof in items:
        if prof not in PROFILES:
            raise ValueError(f"unsupported profile {prof!r}; allowed={PROFILES}")
        if prof not in seen:
            seen.add(prof)
            out.append(prof)
    return out


def build_dm_flakey_table(
    backing_dev: str,
    size_sectors: int,
    up_secs: int,
    down_secs: int,
    mode: str,
    corrupt_byte_offset: int = 0,
) -> list[str]:
    """Builds a safe argv representation of a Linux dm-flakey target line."""
    if not backing_dev.startswith("/dev/") or ".." in backing_dev or " " in backing_dev:
        raise ValueError(f"invalid backing device path: {backing_dev!r}")
    if size_sectors <= 0 or up_secs < 0 or down_secs <= 0:
        raise ValueError("size_sectors and down_secs must be positive; up_secs >= 0")
    if mode not in DM_FLAKEY_MODES:
        raise ValueError(f"unsupported dm-flakey mode: {mode!r}")
    spec = f"0 {size_sectors} flakey {backing_dev} 0 {up_secs} {down_secs}"
    if mode == "drop_writes":
        spec += " 1 drop_writes"
    elif mode == "error_writes":
        spec += " 1 error_writes"
    elif mode == "corrupt_bio_byte":
        if corrupt_byte_offset < 0:
            raise ValueError("corrupt_byte_offset must be non-negative")
        spec += f" 5 corrupt_bio_byte {corrupt_byte_offset} w 85 0"
    elif mode == "torn_flush":
        spec += " 1 drop_writes"
    return ["dmsetup", "create", "elysia-w79c-flakey", "--table", spec]


def partition_matrix(
    filesystems: list[str],
    profiles: list[str],
    slots: int,
) -> list[dict[str, Any]]:
    if not isinstance(slots, int) or isinstance(slots, bool) or not (1 <= slots <= 16):
        raise ValueError("slots must be an integer in 1..=16")
    fs_list = validate_filesystems(filesystems)
    prof_list = validate_profiles(profiles)
    jobs = [{"filesystem": fs, "profile": p} for fs in fs_list for p in prof_list]
    eff = min(slots, len(jobs))
    buckets: list[list[dict[str, str]]] = [[] for _ in range(eff)]
    for i, job in enumerate(jobs):
        buckets[i % eff].append(job)
    return [{"slot_id": f"pt-slot-{i}", "jobs": b} for i, b in enumerate(buckets)]


def validate_baseline(doc: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["baseline root must be a JSON object"]
    if doc.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema {doc.get('schema')!r} (expected {SCHEMA_VERSION!r})")
    fs_map = doc.get("filesystems")
    if not isinstance(fs_map, dict):
        errors.append("filesystems must be a JSON object")
        return errors
    for fs in FOUR_FILESYSTEMS:
        entry = fs_map.get(fs)
        if not isinstance(entry, dict):
            errors.append(f"missing filesystem entry: {fs}")
            continue
        profs = entry.get("profiles")
        if not isinstance(profs, dict):
            errors.append(f"{fs}: profiles must be an object")
            continue
        for prof in PROFILES:
            pe = profs.get(prof)
            if not isinstance(pe, dict):
                errors.append(f"{fs}.{prof}: missing profile entry")
                continue
            status = pe.get("status")
            if status not in ALLOWED_STATUSES:
                errors.append(f"{fs}.{prof}: invalid status {status!r}")
            for field in ("passed", "failed", "skipped"):
                if not _is_nonneg_int(pe.get(field)):
                    errors.append(f"{fs}.{prof}.{field} must be a non-negative integer")
            if status != "executed" and (pe.get("passed", 0) != 0 or pe.get("failed", 0) != 0):
                errors.append(f"{fs}.{prof}: non-executed status must report 0 passed and 0 failed")
            if status == "executed" and pe.get("failed", 0) > 0:
                errors.append(f"{fs}.{prof}: executed profile has failures ({pe.get('failed')})")
    return errors


def compare_ratchet(baseline: dict[str, Any], observed: dict[str, Any]) -> list[str]:
    errors = validate_baseline(baseline) + validate_baseline(observed)
    if errors:
        return errors
    for fs in FOUR_FILESYSTEMS:
        b_profs = baseline["filesystems"][fs]["profiles"]
        o_profs = observed["filesystems"][fs]["profiles"]
        for prof in PROFILES:
            bp = b_profs[prof]
            op = o_profs[prof]
            if bp["status"] == "executed":
                if op["status"] != "executed":
                    errors.append(f"regression: {fs}.{prof} went from executed to {op['status']}")
                elif op["passed"] < bp["passed"]:
                    errors.append(
                        f"regression: {fs}.{prof} passed {op['passed']} < baseline {bp['passed']}"
                    )
                elif op["failed"] > 0:
                    errors.append(f"regression: {fs}.{prof} reported {op['failed']} failures")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="4-FS Purple-Team conformance gate (DAB-1399)")
    parser.add_argument(
        "--baseline",
        default="tests/4fs-conformance-baseline.json",
        help="Path to 4fs-conformance-baseline.json",
    )
    parser.add_argument("--check-baseline", action="store_true")
    parser.add_argument("--observed", help="Optional observed JSON report to ratchet-check")
    parser.add_argument("--mode", choices=("check", "plan"), default="check")
    parser.add_argument("--slots", type=int, default=4)
    args = parser.parse_args(argv)

    base_path = Path(args.baseline)
    try:
        baseline = json.loads(base_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: failed to load baseline {base_path}: {exc}", file=sys.stderr)
        return 1

    if args.check_baseline or args.mode == "check":
        errs = validate_baseline(baseline)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print(f"4fs-pt-gate baseline OK (filesystems={len(FOUR_FILESYSTEMS)}, profiles={len(PROFILES)})")

    if args.observed:
        try:
            observed = json.loads(Path(args.observed).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: failed to load observed {args.observed}: {exc}", file=sys.stderr)
            return 1
        errs = compare_ratchet(baseline, observed)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print("4fs-pt-gate ratchet OK")

    if args.mode == "plan":
        plan = {
            "schema": SCHEMA_VERSION,
            "slots": partition_matrix(list(FOUR_FILESYSTEMS), list(PROFILES), args.slots),
            "dm_flakey_modes": list(DM_FLAKEY_MODES),
        }
        print(json.dumps(plan, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
