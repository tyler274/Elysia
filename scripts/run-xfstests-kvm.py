#!/usr/bin/env python3
"""Parallel KVM runner and fail-closed baseline ratchet for xfstests (DAB-1385).

Supports groups: auto, quick, generic, xfs, f2fs, bcachefs, log.
Supports filesystems: xfs, elysia-zfs, ext4.

All subprocess invocations use argv lists with shell=False. Never fabricates
pass counts when KVM, guest kernel, or rootfs artifacts are unavailable.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "xfstests-baseline/v1"
RATCHET_SCHEMA_VERSION = "xfstests-ratchet/v1"
ALLOWED_GROUPS = ("auto", "quick", "generic", "xfs", "f2fs", "bcachefs", "log")
LEGACY_BASELINE_GROUPS = ("quick", "generic", "xfs", "f2fs", "bcachefs", "log")
ALLOWED_FILESYSTEMS = ("xfs", "elysia-zfs", "ext4")
ALLOWED_STATUSES = ("executed", "pending_kvm_rootfs", "hardware_blocked")
MAX_SLOTS = 16
REQUIRED_KVM_TOOLS = ("qemu-system-x86_64", "mkfs.xfs", "mkfs.ext4", "xfs_repair")

UPSTREAM_XFSTESTS_REPO = "https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git"
UPSTREAM_XFSTESTS_TAG = "v2025.12.09"
UPSTREAM_XFSTESTS_COMMIT = "df16c93a89d3a2f47cacf75c52c3d46a4fb06b93"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_TORTURE_SEED = 0xFFFF_FFFF_FFFF_FFFF

FAILURE_CATEGORIES = (
    "crash_or_panic",
    "corruption_or_fsck",
    "timeout_or_hang",
    "io_or_enospc",
    "permission_or_eperm",
    "unsupported_feature",
    "output_mismatch",
    "unknown",
)


def validate_groups(groups: list[str]) -> list[str]:
    if not groups:
        raise ValueError("at least one xfstests group is required")
    seen: set[str] = set()
    out: list[str] = []
    for g in groups:
        if g not in ALLOWED_GROUPS:
            raise ValueError(f"unsupported xfstests group: {g!r} (allowed: {ALLOWED_GROUPS})")
        if g not in seen:
            seen.add(g)
            out.append(g)
    return out


def validate_filesystems(filesystems: list[str]) -> list[str]:
    if not filesystems:
        raise ValueError("at least one filesystem is required")
    seen: set[str] = set()
    out: list[str] = []
    for fs in filesystems:
        if fs not in ALLOWED_FILESYSTEMS:
            raise ValueError(f"unsupported filesystem: {fs!r} (allowed: {ALLOWED_FILESYSTEMS})")
        if fs not in seen:
            seen.add(fs)
            out.append(fs)
    return out


def partition_work(
    filesystems: list[str],
    groups: list[str],
    slots: int,
) -> list[dict[str, Any]]:
    if not isinstance(slots, int) or isinstance(slots, bool) or slots < 1 or slots > MAX_SLOTS:
        raise ValueError(f"slots must be an integer in 1..={MAX_SLOTS}")
    fs_list = validate_filesystems(filesystems)
    grp_list = validate_groups(groups)
    jobs = [{"filesystem": fs, "group": g} for fs in fs_list for g in grp_list]
    eff_slots = min(slots, len(jobs))
    buckets: list[list[dict[str, str]]] = [[] for _ in range(eff_slots)]
    for idx, job in enumerate(jobs):
        buckets[idx % eff_slots].append(job)
    return [
        {
            "slot_id": f"cyrene-kvm-{i}",
            "jobs": bucket,
        }
        for i, bucket in enumerate(buckets)
    ]


def build_qemu_argv(
    kernel_path: str,
    rootfs_path: str,
    test_disk: str,
    scratch_disk: str,
    memory_mib: int,
    smp: int,
    group: str,
    filesystem: str,
    enable_kvm: bool = True,
    torture_seed: int | None = None,
) -> list[str]:
    if group not in ALLOWED_GROUPS:
        raise ValueError(f"unsupported group: {group!r}")
    if filesystem not in ALLOWED_FILESYSTEMS:
        raise ValueError(f"unsupported filesystem: {filesystem!r}")
    if memory_mib < 512 or memory_mib > 65536:
        raise ValueError("memory_mib must be in 512..=65536")
    if smp < 1 or smp > 32:
        raise ValueError("smp must be in 1..=32")
    append = (
        f"console=ttyS0 panic=1 elysia.xfstests_fs={filesystem} "
        f"elysia.xfstests_group={group}"
    )
    if torture_seed is not None:
        _validate_torture_seed(torture_seed)
        append = f"{append} elysia.xfstests_seed={torture_seed}"
    argv = [
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-m",
        str(memory_mib),
        "-smp",
        str(smp),
        "-nographic",
        "-serial",
        "stdio",
        "-no-reboot",
    ]
    if enable_kvm:
        argv.extend(["-enable-kvm", "-cpu", "host"])
    argv.extend(
        [
            "-kernel",
            kernel_path,
            "-initrd",
            rootfs_path,
            "-drive",
            f"file={test_disk},format=raw,if=virtio,cache=none",
            "-drive",
            f"file={scratch_disk},format=raw,if=virtio,cache=none",
            "-append",
            append,
        ]
    )
    return argv


def _validate_torture_seed(seed: Any) -> int:
    if not isinstance(seed, int) or isinstance(seed, bool) or not (0 <= seed <= MAX_TORTURE_SEED):
        raise ValueError(f"torture seed must be an integer in 0..={MAX_TORTURE_SEED}")
    return seed


def _splitmix64_next(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & MAX_TORTURE_SEED
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MAX_TORTURE_SEED
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MAX_TORTURE_SEED
    return state, z ^ (z >> 31)


def generate_torture_config(
    seed: int,
    filesystem: str,
    group: str,
    memory_mib: int = 2048,
    smp: int = 2,
) -> dict[str, Any]:
    """Generate a deterministic KVM xfstests stress config from a 64-bit seed."""
    _validate_torture_seed(seed)
    if filesystem not in ALLOWED_FILESYSTEMS:
        raise ValueError(f"unsupported filesystem: {filesystem!r}")
    if group not in ALLOWED_GROUPS:
        raise ValueError(f"unsupported group: {group!r}")
    if memory_mib < 512 or memory_mib > 65536:
        raise ValueError("memory_mib must be in 512..=65536")
    if smp < 1 or smp > 32:
        raise ValueError("smp must be in 1..=32")

    # Mix filesystem and group deterministically into initial state.
    mix = seed
    for b in f"{filesystem}:{group}".encode("ascii"):
        mix = ((mix ^ b) * 0x100000001B3) & MAX_TORTURE_SEED
    st, r1 = _splitmix64_next(mix)
    st, r2 = _splitmix64_next(st)
    st, r3 = _splitmix64_next(st)
    st, r4 = _splitmix64_next(st)
    _, r5 = _splitmix64_next(st)

    block_sizes = (4096, 1024, 2048) if filesystem == "ext4" else (4096,)
    return {
        "seed": seed,
        "seed_hex": f"0x{seed:016x}",
        "filesystem": filesystem,
        "group": group,
        "upstream_commit": UPSTREAM_XFSTESTS_COMMIT,
        "block_size": block_sizes[r1 % len(block_sizes)],
        "agcount": 2 + (r2 % 7),
        "stripe_unit_kib": 4 * (1 << (r3 % 4)),
        "fsstress_procs": 2 + (r2 % max(1, smp * 2)),
        "fsstress_ops": 500 + (r3 % 4501),
        "fsx_ops": 1000 + (r4 % 9001),
        "fsx_max_len": 4096 * (1 << (r4 % 5)),
        "drop_writes_pct": (r5 % 11),
        "torture_rounds": 1 + (r5 % 4),
    }


def validate_upstream_pin(pin: Any, *, require_exact: bool = True) -> list[str]:
    """Validate pinned upstream xfstests-dev reference metadata."""
    errors: list[str] = []
    if not isinstance(pin, dict):
        return ["upstream_xfstests must be an object"]
    repo = pin.get("repo")
    tag = pin.get("tag")
    commit = pin.get("commit")
    meta_only = pin.get("metadata_only")

    if not isinstance(repo, str) or not repo.startswith("https://"):
        errors.append("upstream_xfstests.repo must be an https:// URL")
    elif require_exact and repo != UPSTREAM_XFSTESTS_REPO:
        errors.append(
            f"upstream_xfstests.repo mismatch: {repo!r} != {UPSTREAM_XFSTESTS_REPO!r}"
        )
    if not isinstance(tag, str) or not tag.strip():
        errors.append("upstream_xfstests.tag must be a non-empty string")
    elif require_exact and tag != UPSTREAM_XFSTESTS_TAG:
        errors.append(f"upstream_xfstests.tag mismatch: {tag!r} != {UPSTREAM_XFSTESTS_TAG!r}")
    if not isinstance(commit, str) or not HEX40_RE.match(commit):
        errors.append("upstream_xfstests.commit must be a 40-char lowercase hex SHA")
    elif require_exact and commit != UPSTREAM_XFSTESTS_COMMIT:
        errors.append(
            f"upstream_xfstests.commit mismatch: {commit!r} != {UPSTREAM_XFSTESTS_COMMIT!r}"
        )
    if meta_only is not True:
        errors.append("upstream_xfstests.metadata_only must be true")
    return errors


def classify_test_failure(
    test_id: str,
    output: str = "",
    exit_code: int | None = None,
) -> dict[str, str]:
    """Deterministically classify a single xfstests failure into a coarse category."""
    if not isinstance(test_id, str) or not test_id.strip():
        raise ValueError("test_id must be a non-empty string")
    text = output.lower()
    if any(tok in text for tok in ("kernel panic", "oops:", "bug:", "assertion failed", "sigsegv", "panic(")):
        cat, reason = "crash_or_panic", "kernel panic, oops, or fatal fault marker"
    elif any(tok in text for tok in ("xfs_repair", "e2fsck", "corrupt", "bad crc", "checksum mismatch", "orphan", "metadata error")):
        cat, reason = "corruption_or_fsck", "filesystem corruption or fsck/CRC error marker"
    elif exit_code == 124 or any(tok in text for tok in ("timed out", "timeout", "hung task", "deadlock", "watchdog")):
        cat, reason = "timeout_or_hang", "execution timed out or hung"
    elif any(tok in text for tok in ("enospc", "no space left", "input/output error", "eio")):
        cat, reason = "io_or_enospc", "I/O error or ENOSPC marker"
    elif any(tok in text for tok in ("permission denied", "eperm", "eacces", "operation not permitted")):
        cat, reason = "permission_or_eperm", "permission or capability denial"
    elif any(tok in text for tok in ("not supported", "eopnotsupp", "enosys", "notrun", "missing feature")):
        cat, reason = "unsupported_feature", "unsupported feature or syscall"
    elif any(tok in text for tok in ("output mismatch", ".out.bad", "diff -u", "mismatch")):
        cat, reason = "output_mismatch", "golden output diff mismatch"
    else:
        cat, reason = "unknown", f"unclassified failure (exit_code={exit_code})"
    return {"test_id": test_id.strip(), "category": cat, "reason": reason}


def validate_ratchet_doc(doc: Any) -> list[str]:
    """Validate formal/xfstests-ratchet.json fail-closed schema and pin metadata."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["ratchet root must be a JSON object"]
    if doc.get("schema") != RATCHET_SCHEMA_VERSION:
        errors.append(f"invalid schema {doc.get('schema')!r} (expected {RATCHET_SCHEMA_VERSION!r})")
    top_status = doc.get("status")
    if top_status not in ALLOWED_STATUSES:
        errors.append(f"invalid ratchet status: {top_status!r}")
    errors.extend(validate_upstream_pin(doc.get("upstream_xfstests"), require_exact=True))

    allowed = doc.get("allowed_groups")
    if not isinstance(allowed, list) or tuple(allowed) != ALLOWED_GROUPS:
        errors.append(f"allowed_groups must equal {list(ALLOWED_GROUPS)!r}")

    filesystems = doc.get("filesystems")
    if not isinstance(filesystems, dict):
        errors.append("missing filesystems object")
        return errors
    for fs in ALLOWED_FILESYSTEMS:
        fs_entry = filesystems.get(fs)
        if not isinstance(fs_entry, dict):
            errors.append(f"missing filesystem entry: {fs}")
            continue
        groups = fs_entry.get("groups")
        if not isinstance(groups, dict):
            errors.append(f"filesystems.{fs}.groups must be an object")
            continue
        for grp in ALLOWED_GROUPS:
            g = groups.get(grp)
            if not isinstance(g, dict):
                errors.append(f"missing group entry: {fs}.{grp}")
                continue
            status = g.get("status")
            if status not in ALLOWED_STATUSES:
                errors.append(f"{fs}.{grp}.status invalid: {status!r}")
            for field in ("min_passed", "max_failed", "skipped"):
                if not _is_nonneg_int(g.get(field)):
                    errors.append(f"{fs}.{grp}.{field} must be a non-negative integer")
            passing_tests = g.get("passing_tests")
            if not isinstance(passing_tests, list) or not all(
                isinstance(t, str) and t for t in passing_tests
            ):
                errors.append(f"{fs}.{grp}.passing_tests must be a list of non-empty strings")
            elif _is_nonneg_int(g.get("min_passed")) and len(passing_tests) > g["min_passed"]:
                errors.append(f"{fs}.{grp}.passing_tests exceeds min_passed")
            if status == "executed":
                if not isinstance(g.get("run_id"), str) or not g["run_id"].strip():
                    errors.append(f"{fs}.{grp} marked executed without non-empty run_id")
                if not isinstance(g.get("evidence"), str) or not g["evidence"].strip():
                    errors.append(f"{fs}.{grp} marked executed without non-empty evidence")
            else:
                if not isinstance(g.get("unverified_reason"), str) or not g["unverified_reason"].strip():
                    errors.append(f"{fs}.{grp} must explain unverified_reason when status != executed")
                if g.get("min_passed", 0) != 0 or g.get("max_failed", 0) != 0:
                    errors.append(
                        f"{fs}.{grp} cannot claim non-zero counts when status != executed"
                    )
    for extra_fs in filesystems:
        if extra_fs not in ALLOWED_FILESYSTEMS:
            errors.append(f"unknown filesystem entry: {extra_fs}")
    return errors


def evaluate_ratchet_v2(
    ratchet: dict[str, Any],
    observed: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Compare observed xfstests results against formal/xfstests-ratchet.json."""
    errors = [f"ratchet: {e}" for e in validate_ratchet_doc(ratchet)]
    if not isinstance(observed, dict):
        return False, errors + ["observed: root must be a JSON object"]
    if "upstream_xfstests" in observed:
        errors.extend(f"observed: {e}" for e in validate_upstream_pin(observed["upstream_xfstests"]))
    o_fs = observed.get("filesystems")
    if not isinstance(o_fs, dict):
        return False, errors + ["observed: missing filesystems object"]
    if errors:
        return False, errors

    r_fs = ratchet["filesystems"]
    for fs in ALLOWED_FILESYSTEMS:
        if fs not in o_fs or not isinstance(o_fs[fs], dict):
            errors.append(f"observed: missing filesystem {fs}")
            continue
        o_groups = o_fs[fs].get("groups")
        if not isinstance(o_groups, dict):
            errors.append(f"observed: missing groups for {fs}")
            continue
        for grp in ALLOWED_GROUPS:
            rg = r_fs[fs]["groups"][grp]
            if grp not in o_groups or not isinstance(o_groups[grp], dict):
                errors.append(f"observed: missing group {fs}.{grp}")
                continue
            og = o_groups[grp]
            o_status = og.get("status")
            if o_status not in ALLOWED_STATUSES:
                errors.append(f"observed: invalid status for {fs}.{grp}: {o_status!r}")
                continue
            passed = og.get("passed", 0)
            failed = og.get("failed", 0)
            passing = og.get("passing_tests", [])
            if not _is_nonneg_int(passed) or not _is_nonneg_int(failed):
                errors.append(f"observed: {fs}.{grp} passed/failed must be non-negative ints")
                continue
            if o_status != "executed":
                if passed != 0 or failed != 0:
                    errors.append(
                        f"observed: {fs}.{grp} cannot claim passed/failed when status={o_status!r}"
                    )
                if rg["status"] == "executed":
                    errors.append(
                        f"regression {fs}.{grp}: executed ratchet downgraded to {o_status!r}"
                    )
                continue
            if not isinstance(og.get("run_id"), str) or not og["run_id"].strip():
                errors.append(f"observed: {fs}.{grp} executed without run_id")
            if not isinstance(og.get("evidence"), str) or not og["evidence"].strip():
                errors.append(f"observed: {fs}.{grp} executed without evidence")
            if passed < rg["min_passed"]:
                errors.append(
                    f"regression {fs}.{grp}: passed {passed} < min_passed {rg['min_passed']}"
                )
            if failed > rg["max_failed"]:
                errors.append(
                    f"regression {fs}.{grp}: failed {failed} > max_failed {rg['max_failed']}"
                )
            lost = sorted(set(rg["passing_tests"]) - set(passing))
            if lost:
                errors.append(f"regression {fs}.{grp}: previously passing tests missing: {lost}")
    return len(errors) == 0, errors


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def validate_baseline_doc(doc: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["baseline root must be a JSON object"]
    if doc.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema {doc.get('schema')!r} (expected {SCHEMA_VERSION!r})")

    host_smoke = doc.get("host_smoke")
    if not isinstance(host_smoke, dict):
        errors.append("missing host_smoke object")
    else:
        for key in ("mkfs_xfs_repair_clean", "mkfs_ext4_e2fsck_clean"):
            if not isinstance(host_smoke.get(key), bool):
                errors.append(f"host_smoke.{key} must be a boolean")
        for key in ("fs_xfs_host_passed", "fs_ext4_host_passed"):
            if not _is_nonneg_int(host_smoke.get(key)):
                errors.append(f"host_smoke.{key} must be a non-negative integer")

    filesystems = doc.get("filesystems")
    if not isinstance(filesystems, dict):
        errors.append("missing filesystems object")
        return errors

    for fs in ALLOWED_FILESYSTEMS:
        if fs not in filesystems:
            errors.append(f"missing filesystem entry: {fs}")
            continue
        fs_entry = filesystems[fs]
        if not isinstance(fs_entry, dict):
            errors.append(f"filesystems.{fs} must be an object")
            continue
        groups = fs_entry.get("groups")
        if not isinstance(groups, dict):
            errors.append(f"filesystems.{fs}.groups must be an object")
            continue
        for grp in ALLOWED_GROUPS:
            if grp not in groups:
                if grp in LEGACY_BASELINE_GROUPS:
                    errors.append(f"missing group entry: {fs}.{grp}")
                continue
            g = groups[grp]
            if not isinstance(g, dict):
                errors.append(f"{fs}.{grp} must be an object")
                continue
            status = g.get("status")
            if status not in ALLOWED_STATUSES:
                errors.append(f"{fs}.{grp}.status invalid: {status!r}")
            for field in ("passed", "failed", "skipped"):
                if not _is_nonneg_int(g.get(field)):
                    errors.append(f"{fs}.{grp}.{field} must be a non-negative integer")
            passing_tests = g.get("passing_tests")
            if not isinstance(passing_tests, list) or not all(
                isinstance(t, str) and t for t in passing_tests
            ):
                errors.append(f"{fs}.{grp}.passing_tests must be a list of non-empty strings")
            elif _is_nonneg_int(g.get("passed")) and len(passing_tests) > g["passed"]:
                errors.append(f"{fs}.{grp}.passing_tests exceeds passed count")
            if status == "executed":
                if not isinstance(g.get("run_id"), str) or not g["run_id"].strip():
                    errors.append(f"{fs}.{grp} marked executed without non-empty run_id")
                if not isinstance(g.get("evidence"), str) or not g["evidence"].strip():
                    errors.append(f"{fs}.{grp} marked executed without non-empty evidence")
            else:
                if not isinstance(g.get("unverified_reason"), str) or not g["unverified_reason"].strip():
                    errors.append(f"{fs}.{grp} must explain unverified_reason when status != executed")
                if g.get("passed", 0) != 0 or g.get("failed", 0) != 0:
                    errors.append(f"{fs}.{grp} cannot claim passed/failed counts when status != executed")

    for extra_fs in filesystems:
        if extra_fs not in ALLOWED_FILESYSTEMS:
            errors.append(f"unknown filesystem entry: {extra_fs}")
    return errors


def evaluate_ratchet(baseline: dict[str, Any], observed: dict[str, Any]) -> tuple[bool, list[str]]:
    errors = [f"baseline: {e}" for e in validate_baseline_doc(baseline)]
    errors.extend(f"observed: {e}" for e in validate_baseline_doc(observed))
    if errors:
        return False, errors

    b_fs = baseline["filesystems"]
    o_fs = observed["filesystems"]
    for fs in ALLOWED_FILESYSTEMS:
        for grp in ALLOWED_GROUPS:
            if grp not in b_fs[fs]["groups"] or grp not in o_fs[fs]["groups"]:
                continue
            bg = b_fs[fs]["groups"][grp]
            og = o_fs[fs]["groups"][grp]
            if og["passed"] < bg["passed"]:
                errors.append(
                    f"regression {fs}.{grp}: passed {og['passed']} < baseline {bg['passed']}"
                )
            if og["failed"] > bg["failed"]:
                errors.append(
                    f"regression {fs}.{grp}: failed {og['failed']} > baseline {bg['failed']}"
                )
            lost = sorted(set(bg["passing_tests"]) - set(og["passing_tests"]))
            if lost:
                errors.append(f"regression {fs}.{grp}: previously passing tests missing: {lost}")
    return len(errors) == 0, errors


def detect_missing_runtime_prereqs(kernel_path: str | None, rootfs_path: str | None) -> list[str]:
    missing: list[str] = []
    for tool in REQUIRED_KVM_TOOLS:
        if shutil.which(tool) is None:
            missing.append(f"tool:{tool}")
    if not os.path.exists("/dev/kvm"):
        missing.append("device:/dev/kvm")
    if not kernel_path or not Path(kernel_path).is_file():
        missing.append("artifact:kernel")
    if not rootfs_path or not Path(rootfs_path).is_file():
        missing.append("artifact:rootfs")
    return missing


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Elysia xfstests KVM parallel slot runner & ratchet")
    parser.add_argument(
        "--groups",
        default=",".join(ALLOWED_GROUPS),
        help="Comma-separated xfstests groups",
    )
    parser.add_argument(
        "--filesystems",
        default=",".join(ALLOWED_FILESYSTEMS),
        help="Comma-separated filesystems (xfs,elysia-zfs,ext4)",
    )
    parser.add_argument("--slots", type=int, default=3, help="Number of parallel cyrene-kvm slots")
    parser.add_argument("--baseline", default="tests/xfstests-baseline.json")
    parser.add_argument("--observed", default=None, help="Observed result JSON to ratchet against baseline")
    parser.add_argument("--ratchet", default="formal/xfstests-ratchet.json")
    parser.add_argument("--check-ratchet", action="store_true")
    parser.add_argument("--observed-ratchet", default=None, help="Observed JSON to compare against --ratchet")
    parser.add_argument("--torture-seed", type=int, default=None, help="Deterministic 64-bit stress config seed")
    parser.add_argument("--kernel", default=None, help="Guest kernel image path for KVM execute mode")
    parser.add_argument("--rootfs", default=None, help="xfstests rootfs initrd path for KVM execute mode")
    parser.add_argument("--memory-mib", type=int, default=2048)
    parser.add_argument("--smp", type=int, default=2)
    parser.add_argument("--mode", choices=("plan", "execute"), default="plan")
    parser.add_argument("--check-baseline", action="store_true")
    parser.add_argument("--output", default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    baseline_path = Path(args.baseline)

    if args.check_baseline:
        doc = json.loads(baseline_path.read_text(encoding="utf-8"))
        errs = validate_baseline_doc(doc)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print(f"xfstests-baseline: OK ({baseline_path})")
        return 0

    if args.observed:
        baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
        observed_doc = json.loads(Path(args.observed).read_text(encoding="utf-8"))
        ok, errs = evaluate_ratchet(baseline_doc, observed_doc)
        if not ok:
            for e in errs:
                print(f"RATCHET FAIL: {e}", file=sys.stderr)
            return 1
        print("xfstests-ratchet: PASS")
        return 0

    if args.check_ratchet:
        ratchet_path = Path(args.ratchet)
        doc = json.loads(ratchet_path.read_text(encoding="utf-8"))
        errs = validate_ratchet_doc(doc)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print(f"xfstests-ratchet: OK ({ratchet_path})")
        return 0

    if args.observed_ratchet:
        ratchet_doc = json.loads(Path(args.ratchet).read_text(encoding="utf-8"))
        observed_doc = json.loads(Path(args.observed_ratchet).read_text(encoding="utf-8"))
        ok, errs = evaluate_ratchet_v2(ratchet_doc, observed_doc)
        if not ok:
            for e in errs:
                print(f"RATCHET FAIL: {e}", file=sys.stderr)
            return 1
        print("xfstests-ratchet: PASS")
        return 0

    if args.torture_seed is not None:
        _validate_torture_seed(args.torture_seed)

    groups = validate_groups([g.strip() for g in args.groups.split(",") if g.strip()])
    filesystems = validate_filesystems([f.strip() for f in args.filesystems.split(",") if f.strip()])
    slot_plan = partition_work(filesystems, groups, args.slots)

    if args.mode == "execute":
        missing = detect_missing_runtime_prereqs(args.kernel, args.rootfs)
        if missing:
            report = {
                "status": "HARDWARE_BLOCKED",
                "missing": missing,
                "slots": slot_plan,
            }
            text = json.dumps(report, indent=2, sort_keys=True) + "\n"
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
            print(text, end="")
            return 2

    kernel = args.kernel or "<guest-kernel>"
    rootfs = args.rootfs or "<xfstests-rootfs>"
    rendered_slots = []
    for slot in slot_plan:
        commands = []
        for job in slot["jobs"]:
            fs = job["filesystem"]
            grp = job["group"]
            cmd_entry: dict[str, Any] = {
                "filesystem": fs,
                "group": grp,
                "argv": build_qemu_argv(
                    kernel_path=kernel,
                    rootfs_path=rootfs,
                    test_disk=f"/tmp/{slot['slot_id']}-{fs}-{grp}-test.img",
                    scratch_disk=f"/tmp/{slot['slot_id']}-{fs}-{grp}-scratch.img",
                    memory_mib=args.memory_mib,
                    smp=args.smp,
                    group=grp,
                    filesystem=fs,
                    torture_seed=args.torture_seed,
                ),
            }
            if args.torture_seed is not None:
                cmd_entry["torture_config"] = generate_torture_config(
                    seed=args.torture_seed,
                    filesystem=fs,
                    group=grp,
                    memory_mib=args.memory_mib,
                    smp=args.smp,
                )
            commands.append(cmd_entry)
        rendered_slots.append({"slot_id": slot["slot_id"], "commands": commands})

    plan_doc: dict[str, Any] = {
        "schema": "xfstests-kvm-plan/v1",
        "mode": args.mode,
        "upstream_xfstests": {
            "repo": UPSTREAM_XFSTESTS_REPO,
            "tag": UPSTREAM_XFSTESTS_TAG,
            "commit": UPSTREAM_XFSTESTS_COMMIT,
            "metadata_only": True,
        },
        "groups": groups,
        "filesystems": filesystems,
        "slots": rendered_slots,
    }
    if args.torture_seed is not None:
        plan_doc["torture_seed"] = args.torture_seed
    text = json.dumps(plan_doc, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
