#!/usr/bin/env python3
"""Unit tests for scripts/run-xfstests-kvm.py (DAB-1385)."""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run-xfstests-kvm.py"
BASELINE = ROOT / "tests" / "xfstests-baseline.json"
RATCHET = ROOT / "formal" / "xfstests-ratchet.json"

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

    def test_auto_group_and_pinned_upstream_metadata(self) -> None:
        self.assertIn("auto", mod.ALLOWED_GROUPS)
        self.assertEqual(mod.validate_groups(["auto", "quick", "auto"]), ["auto", "quick"])
        argv = mod.build_qemu_argv("/k", "/r", "/t", "/s", 2048, 2, "auto", "xfs", torture_seed=42)
        self.assertTrue(any("elysia.xfstests_group=auto" in a for a in argv))
        self.assertTrue(any("elysia.xfstests_seed=42" in a for a in argv))

        good_pin = {
            "repo": mod.UPSTREAM_XFSTESTS_REPO,
            "tag": "v2025.12.09",
            "commit": "df16c93a89d3a2f47cacf75c52c3d46a4fb06b93",
            "metadata_only": True,
        }
        self.assertEqual(mod.validate_upstream_pin(good_pin), [])

        bad_commit = dict(good_pin, commit="0" * 40)
        self.assertNotEqual(mod.validate_upstream_pin(bad_commit), [])
        bad_tag = dict(good_pin, tag="v2024.01.01")
        self.assertNotEqual(mod.validate_upstream_pin(bad_tag), [])
        bad_meta = dict(good_pin, metadata_only=False)
        self.assertNotEqual(mod.validate_upstream_pin(bad_meta), [])
        bad_repo = dict(good_pin, repo="git://example.invalid/xfstests.git")
        self.assertNotEqual(mod.validate_upstream_pin(bad_repo), [])

    def test_repo_ratchet_is_pending_kvm_rootfs_and_fail_closed(self) -> None:
        doc = json.loads(RATCHET.read_text(encoding="utf-8"))
        self.assertEqual(mod.validate_ratchet_doc(doc), [])
        self.assertEqual(doc["status"], "pending_kvm_rootfs")
        self.assertEqual(doc["upstream_xfstests"]["tag"], "v2025.12.09")
        self.assertEqual(
            doc["upstream_xfstests"]["commit"],
            "df16c93a89d3a2f47cacf75c52c3d46a4fb06b93",
        )
        for fs in mod.ALLOWED_FILESYSTEMS:
            for grp in mod.ALLOWED_GROUPS:
                entry = doc["filesystems"][fs]["groups"][grp]
                self.assertEqual(entry["status"], "pending_kvm_rootfs")
                self.assertEqual(entry["min_passed"], 0)
                self.assertEqual(entry["max_failed"], 0)

        # Fabricated counts under pending_kvm_rootfs must fail closed.
        fab = copy.deepcopy(doc)
        fab["filesystems"]["xfs"]["groups"]["auto"]["min_passed"] = 3
        self.assertNotEqual(mod.validate_ratchet_doc(fab), [])

        # Executed ratchet detects pass drop, fail rise, lost test, and downgrade.
        r_exec = copy.deepcopy(doc)
        rg = r_exec["filesystems"]["xfs"]["groups"]["auto"]
        rg["status"] = "executed"
        rg["min_passed"] = 2
        rg["max_failed"] = 0
        rg["passing_tests"] = ["generic/001", "generic/002"]
        rg["run_id"] = "kvm-1"
        rg["evidence"] = "serial-1.log"

        obs = copy.deepcopy(doc)
        obs["filesystems"]["xfs"]["groups"]["auto"] = {
            "status": "executed",
            "passed": 2,
            "failed": 0,
            "skipped": 0,
            "passing_tests": ["generic/001", "generic/002"],
            "run_id": "kvm-2",
            "evidence": "serial-2.log",
        }
        self.assertEqual(mod.evaluate_ratchet_v2(r_exec, obs), (True, []))

        reg_drop = copy.deepcopy(obs)
        reg_drop["filesystems"]["xfs"]["groups"]["auto"]["passed"] = 1
        reg_drop["filesystems"]["xfs"]["groups"]["auto"]["passing_tests"] = ["generic/001"]
        ok, errs = mod.evaluate_ratchet_v2(r_exec, reg_drop)
        self.assertFalse(ok)
        self.assertTrue(any("passed 1 < min_passed 2" in e for e in errs))

        reg_fail = copy.deepcopy(obs)
        reg_fail["filesystems"]["xfs"]["groups"]["auto"]["failed"] = 1
        ok, errs = mod.evaluate_ratchet_v2(r_exec, reg_fail)
        self.assertFalse(ok)
        self.assertTrue(any("failed 1 > max_failed 0" in e for e in errs))

        reg_down = copy.deepcopy(obs)
        reg_down["filesystems"]["xfs"]["groups"]["auto"] = {
            "status": "pending_kvm_rootfs",
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "passing_tests": [],
        }
        ok, errs = mod.evaluate_ratchet_v2(r_exec, reg_down)
        self.assertFalse(ok)
        self.assertTrue(any("downgraded" in e for e in errs))

    def test_failure_classification_categories(self) -> None:
        cases = [
            ("xfs/001", "Kernel panic - not syncing", None, "crash_or_panic"),
            ("xfs/002", "xfs_repair found bad CRC in AG", 1, "corruption_or_fsck"),
            ("generic/010", "process hung", 124, "timeout_or_hang"),
            ("generic/020", "ENOSPC: no space left on device", 1, "io_or_enospc"),
            ("generic/030", "Operation not permitted", 1, "permission_or_eperm"),
            ("generic/040", "feature not supported (EOPNOTSUPP)", 1, "unsupported_feature"),
            ("generic/050", "output mismatch in .out.bad", 1, "output_mismatch"),
            ("generic/099", "unexpected exit", 2, "unknown"),
        ]
        for tid, out, rc, expected in cases:
            res = mod.classify_test_failure(tid, out, rc)
            self.assertEqual(res["category"], expected, tid)
            self.assertEqual(res["test_id"], tid)
        with self.assertRaises(ValueError):
            mod.classify_test_failure("", "panic")

    def test_torture_seed_deterministic_and_cli_modes(self) -> None:
        c1 = mod.generate_torture_config(1337, "xfs", "auto", 2048, 2)
        c2 = mod.generate_torture_config(1337, "xfs", "auto", 2048, 2)
        c3 = mod.generate_torture_config(1338, "xfs", "auto", 2048, 2)
        self.assertEqual(c1, c2)
        self.assertNotEqual(c1, c3)
        self.assertEqual(c1["upstream_commit"], mod.UPSTREAM_XFSTESTS_COMMIT)
        with self.assertRaises(ValueError):
            mod.generate_torture_config(-1, "xfs", "auto")
        with self.assertRaises(ValueError):
            mod.generate_torture_config(True, "xfs", "auto")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mod.main(["--check-ratchet", "--ratchet", str(RATCHET)])
        self.assertEqual(rc, 0)
        self.assertIn("OK", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            obs_path = Path(tmp) / "obs.json"
            obs_path.write_text(RATCHET.read_text(encoding="utf-8"), encoding="utf-8")
            obs_doc = json.loads(obs_path.read_text(encoding="utf-8"))
            for fs in mod.ALLOWED_FILESYSTEMS:
                for grp in mod.ALLOWED_GROUPS:
                    g = obs_doc["filesystems"][fs]["groups"][grp]
                    g["passed"] = g.pop("min_passed")
                    g["failed"] = g.pop("max_failed")
            obs_path.write_text(json.dumps(obs_doc), encoding="utf-8")
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = mod.main(
                    ["--ratchet", str(RATCHET), "--observed-ratchet", str(obs_path)]
                )
            self.assertEqual(rc, 0)

        plan_buf = io.StringIO()
        with redirect_stdout(plan_buf):
            rc = mod.main(
                [
                    "--mode",
                    "plan",
                    "--groups",
                    "auto",
                    "--filesystems",
                    "xfs",
                    "--slots",
                    "1",
                    "--torture-seed",
                    "99",
                ]
            )
        self.assertEqual(rc, 0)
        plan = json.loads(plan_buf.getvalue())
        self.assertEqual(plan["upstream_xfstests"]["commit"], mod.UPSTREAM_XFSTESTS_COMMIT)
        self.assertEqual(plan["torture_seed"], 99)
        self.assertEqual(plan["slots"][0]["commands"][0]["torture_config"]["seed"], 99)


if __name__ == "__main__":
    unittest.main()
