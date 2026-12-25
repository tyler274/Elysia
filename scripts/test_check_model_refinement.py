#!/usr/bin/env python3
"""Unit tests for scripts/check-model-refinement.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent / "check-model-refinement.py"
_SPEC = importlib.util.spec_from_file_location("check_model_refinement", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)


class CheckModelRefinementTest(unittest.TestCase):
    def test_matching_const_and_enum_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "v.rs").write_text(
                "pub spec const PAGE_BYTES: nat = 4096;\n"
                "pub spec const PHASE_DONE: nat = 5;\n"
                "pub spec const LIMIT: nat = 4 * 1024;\n",
                encoding="utf-8",
            )
            (root / "r.rs").write_text(
                "pub const PAGE_SIZE: usize = 4_096;\n"
                "pub const LIMIT: usize = 1 << 12;\n"
                "pub enum Phase { Done = 5, }\n",
                encoding="utf-8",
            )
            bindings = (
                ("v.rs", "PAGE_BYTES", "r.rs", "PAGE_SIZE"),
                ("v.rs", "PHASE_DONE", "r.rs", "Done"),
                ("v.rs", "LIMIT", "r.rs", "LIMIT"),
            )
            errors, checked = _MOD.check_parity(root, bindings)
            self.assertEqual(errors, [])
            self.assertEqual(checked, 3)

    def test_drift_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "v.rs").write_text("pub spec const X: nat = 64;\n", encoding="utf-8")
            (root / "r.rs").write_text("pub const X: usize = 128;\n", encoding="utf-8")
            errors, checked = _MOD.check_parity(root, (("v.rs", "X", "r.rs", "X"),))
            self.assertEqual(checked, 1)
            self.assertEqual(len(errors), 1)
            self.assertIn("drift detected", errors[0])

    def test_missing_symbol_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "v.rs").write_text("pub spec const X: nat = 1;\n", encoding="utf-8")
            (root / "r.rs").write_text("pub const OTHER: usize = 1;\n", encoding="utf-8")
            errors, checked = _MOD.check_parity(root, (("v.rs", "X", "r.rs", "MISSING"),))
            self.assertEqual(checked, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("missing", errors[0])


if __name__ == "__main__":
    unittest.main()
