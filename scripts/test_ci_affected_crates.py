#!/usr/bin/env python3
"""Unit tests for scripts/ci-affected-crates.py."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent / "ci-affected-crates.py"
_SPEC = importlib.util.spec_from_file_location("ci_affected_crates", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)


class CiAffectedCratesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.pkg_dirs = {
            "elysia-sync": "crates/core/sync",
            "elysia-memory": "crates/core/memory",
            "elysia-vfs": "crates/fs/vfs",
            "elysia-rdma": "crates/net/rdma",
        }
        self.reverse_deps = {
            "elysia-sync": {"elysia-memory"},
            "elysia-memory": {"elysia-vfs"},
        }

    def test_transitive_reverse_closure(self) -> None:
        full, ws, standalone = _MOD.compute_reverse_closure(
            self.pkg_dirs,
            self.reverse_deps,
            ["crates/core/sync/src/lib.rs"],
        )
        self.assertFalse(full)
        self.assertEqual(ws, {"elysia-sync", "elysia-memory", "elysia-vfs"})
        self.assertEqual(standalone, set())

    def test_global_trigger_forces_full_matrix(self) -> None:
        for trigger in ("Cargo.toml", "Cargo.lock", ".github/workflows/ci.yml", "formal/proof-ratchet.json"):
            full, _, _ = _MOD.compute_reverse_closure(self.pkg_dirs, self.reverse_deps, [trigger])
            self.assertTrue(full, f"{trigger} must force full matrix")

    def test_standalone_crate_selection(self) -> None:
        full, ws, standalone = _MOD.compute_reverse_closure(
            self.pkg_dirs,
            self.reverse_deps,
            ["crates/drivers/dmabuf-nvme/src/lib.rs"],
        )
        self.assertFalse(full)
        self.assertEqual(ws, set())
        self.assertEqual(standalone, {"standalone_dmabuf_nvme"})

    def test_docs_only_change_skips_tier2_packages(self) -> None:
        full, ws, standalone = _MOD.compute_reverse_closure(
            self.pkg_dirs,
            self.reverse_deps,
            ["README.md"],
        )
        self.assertFalse(full)
        outputs = _MOD.build_outputs(full, ws, standalone)
        self.assertEqual(outputs["full"], "false")
        self.assertEqual(outputs["kani_core_mem_arch"], "")
        self.assertEqual(outputs["loom_packages"], "")
        self.assertEqual(outputs["miri_core_packages"], "")
        self.assertEqual(outputs["run_cve_loom"], "false")

    def test_full_outputs_include_all_shards(self) -> None:
        outputs = _MOD.build_outputs(True, set(), set())
        self.assertEqual(outputs["full"], "true")
        self.assertIn("elysia-core", outputs["kani_core_mem_arch"])
        self.assertIn("elysia-bpf", outputs["loom_packages"])
        self.assertEqual(outputs["kani_all_core_mem_arch"], "elysia-memory")
        self.assertEqual(outputs["run_cve_loom"], "true")
        self.assertEqual(outputs["standalone_dmabuf_nvme"], "true")


if __name__ == "__main__":
    unittest.main()
