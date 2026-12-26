#!/usr/bin/env python3
"""Parallel KVM runner and fail-closed baseline ratchet for xfstests (DAB-1385).

Supports groups: quick, generic, xfs, f2fs, bcachefs, log.
Supports filesystems: xfs, elysia-zfs, ext4.

All subprocess invocations use argv lists with shell=False. Never fabricates
pass counts when KVM, guest kernel, or rootfs artifacts are unavailable.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "xfstests-baseline/v1"
ALLOWED_GROUPS = ("quick", "generic", "xfs", "f2fs", "bcachefs", "log")
ALLOWED_FILESYSTEMS = ("xfs", "elysia-zfs", "ext4")
ALLOWED_STATUSES = ("executed", "pending_kvm_rootfs", "hardware_blocked")
MAX_SLOTS = 16
REQUIRED_KVM_TOOLS = ("qemu-system-x86_64", "mkfs.xfs", "mkfs.ext4", "xfs_repair")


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
) -> list[str]:
    if group not in ALLOWED_GROUPS:
        raise ValueError(f"unsupported group: {group!r}")
    if filesystem not in ALLOWED_FILESYSTEMS:
        raise ValueError(f"unsupported filesystem: {filesystem!r}")
    if memory_mib < 512 or memory_mib > 65536:
        raise ValueError("memory_mib must be in 512..=65536")
    if smp < 1 or smp > 32:
        raise ValueError("smp must be in 1..=32")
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
            f"console=ttyS0 panic=1 elysia.xfstests_fs={filesystem} elysia.xfstests_group={group}",
        ]
    )
    return argv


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
            commands.append(
                {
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
                    ),
                }
            )
        rendered_slots.append({"slot_id": slot["slot_id"], "commands": commands})

    plan_doc = {
        "schema": "xfstests-kvm-plan/v1",
        "mode": args.mode,
        "groups": groups,
        "filesystems": filesystems,
        "slots": rendered_slots,
    }
    text = json.dumps(plan_doc, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
