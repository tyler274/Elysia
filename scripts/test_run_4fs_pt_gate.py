#!/usr/bin/env python3
"""Unit tests for scripts/run-4fs-pt-gate.py (DAB-1399)."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run-4fs-pt-gate.py"
BASELINE = ROOT / "tests" / "4fs-conformance-baseline.json"


def _load_mod():
    spec = importlib.util.spec_from_file_location("run_4fs_pt_gate", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FourFsPtGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_mod()
        self.baseline = json.loads(BASELINE.read_text(encoding="utf-8"))

    def test_baseline_valid(self) -> None:
        self.assertEqual(self.mod.validate_baseline(self.baseline), [])

    def test_partition_matrix_complete_and_disjoint(self) -> None:
        slots = self.mod.partition_matrix(
            list(self.mod.FOUR_FILESYSTEMS), list(self.mod.PROFILES), 4
        )
        seen = []
        for s in slots:
            seen.extend((j["filesystem"], j["profile"]) for j in s["jobs"])
        self.assertEqual(len(seen), 16)
        self.assertEqual(len(set(seen)), 16)

    def test_dm_flakey_argv_rejects_bad_paths_and_modes(self) -> None:
        argv = self.mod.build_dm_flakey_table("/dev/vdb", 65536, 10, 5, "drop_writes")
        self.assertEqual(argv[0], "dmsetup")
        self.assertIn("drop_writes", argv[-1])
        with self.assertRaises(ValueError):
            self.mod.build_dm_flakey_table("../etc/passwd", 65536, 10, 5, "drop_writes")
        with self.assertRaises(ValueError):
            self.mod.build_dm_flakey_table("/dev/vdb", 65536, 10, 5, "bad_mode")

    def test_non_executed_cannot_fabricate_pass_counts(self) -> None:
        bad = copy.deepcopy(self.baseline)
        bad["filesystems"]["fs-bcachefs"]["profiles"]["host_pt_chaos"]["passed"] = 3
        errs = self.mod.validate_baseline(bad)
        self.assertTrue(any("non-executed" in e for e in errs))

    def test_ratchet_rejects_pass_regression_and_executed_flip(self) -> None:
        reg = copy.deepcopy(self.baseline)
        reg["filesystems"]["fs-xfs"]["profiles"]["host_pt_chaos"]["passed"] = 0
        errs = self.mod.compare_ratchet(self.baseline, reg)
        self.assertTrue(any("regression" in e for e in errs))

        flip = copy.deepcopy(self.baseline)
        flip["filesystems"]["elysia-zfs"]["profiles"]["host_pt_chaos"] = {
            "status": "pending_kvm_rootfs",
            "passed": 0,
            "failed": 0,
            "skipped": 0,
        }
        errs2 = self.mod.compare_ratchet(self.baseline, flip)
        self.assertTrue(any("regression" in e for e in errs2))

    def test_cli_plan_and_check(self) -> None:
        rc = self.mod.main(["--baseline", str(BASELINE), "--check-baseline"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
