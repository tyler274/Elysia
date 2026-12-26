#!/usr/bin/env python3
"""Unit tests for scripts/run-xfstests-kvm.py (DAB-1385)."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run-xfstests-kvm.py"
BASELINE = ROOT / "tests" / "xfstests-baseline.json"

spec = importlib.util.spec_from_file_location("run_xfstests_kvm", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
sys.modules["run_xfstests_kvm"] = mod
spec.loader.exec_module(mod)


class RunXfStestsKvmTests(unittest.TestCase):
    def test_repo_baseline_valid(self) -> None:
        doc = json.loads(BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(mod.validate_baseline_doc(doc), [])

    def test_partition_work_covers_all_jobs_once(self) -> None:
        for slots in (1, 2, 3, 5, 16):
            plan = mod.partition_work(list(mod.ALLOWED_FILESYSTEMS), list(mod.ALLOWED_GROUPS), slots)
            seen = [(j["filesystem"], j["group"]) for s in plan for j in s["jobs"]]
            expected = [(fs, g) for fs in mod.ALLOWED_FILESYSTEMS for g in mod.ALLOWED_GROUPS]
            self.assertEqual(sorted(seen), sorted(expected))
            self.assertEqual(len(seen), len(set(seen)))

    def test_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            mod.validate_groups(["bogus"])
        with self.assertRaises(ValueError):
            mod.validate_filesystems(["ntfs"])
        with self.assertRaises(ValueError):
            mod.partition_work(["xfs"], ["quick"], 0)
        with self.assertRaises(ValueError):
            mod.partition_work(["xfs"], ["quick"], 17)

    def test_qemu_argv_uses_no_shell_and_validates_bounds(self) -> None:
        argv = mod.build_qemu_argv(
            "/boot/kernel",
            "/boot/initrd",
            "/tmp/test.img",
            "/tmp/scratch.img",
            2048,
            2,
            "quick",
            "xfs",
        )
        self.assertEqual(argv[0], "qemu-system-x86_64")
        self.assertIn("-enable-kvm", argv)
        self.assertIn("-nographic", argv)
        with self.assertRaises(ValueError):
            mod.build_qemu_argv("/k", "/r", "/t", "/s", 128, 2, "quick", "xfs")

    def test_ratchet_detects_regressions_and_fabrication(self) -> None:
        base = json.loads(BASELINE.read_text(encoding="utf-8"))
        base_exec = copy.deepcopy(base)
        entry = base_exec["filesystems"]["xfs"]["groups"]["quick"]
        entry["status"] = "executed"
        entry["passed"] = 2
        entry["failed"] = 0
        entry["passing_tests"] = ["generic/001", "generic/002"]
        entry["run_id"] = "run-1"
        entry["evidence"] = "log-1"
        self.assertEqual(mod.evaluate_ratchet(base_exec, base_exec), (True, []))

        reg_pass = copy.deepcopy(base_exec)
        reg_pass["filesystems"]["xfs"]["groups"]["quick"]["passed"] = 1
        reg_pass["filesystems"]["xfs"]["groups"]["quick"]["passing_tests"] = ["generic/001"]
        ok, errs = mod.evaluate_ratchet(base_exec, reg_pass)
        self.assertFalse(ok)
        self.assertTrue(any("passed 1 < baseline 2" in e for e in errs))

        reg_fail = copy.deepcopy(base_exec)
        reg_fail["filesystems"]["xfs"]["groups"]["quick"]["failed"] = 1
        ok, errs = mod.evaluate_ratchet(base_exec, reg_fail)
        self.assertFalse(ok)
        self.assertTrue(any("failed 1 > baseline 0" in e for e in errs))

        fab = copy.deepcopy(base)
        fab["filesystems"]["xfs"]["groups"]["quick"]["passed"] = 5
        self.assertNotEqual(mod.validate_baseline_doc(fab), [])

        no_ev = copy.deepcopy(base_exec)
        del no_ev["filesystems"]["xfs"]["groups"]["quick"]["evidence"]
        self.assertNotEqual(mod.validate_baseline_doc(no_ev), [])


if __name__ == "__main__":
    unittest.main()
