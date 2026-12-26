#!/usr/bin/env python3

import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu_runner


class TestQemuRunner(unittest.TestCase):
    def test_gdb_stub_disabled_by_default(self):
        args = qemu_runner.build_parser().parse_args(["kernel.elf"])
        cmd = qemu_runner.build_qemu_command(args, "kernel.bin")
        self.assertNotIn("-s", cmd)
        self.assertNotIn("-S", cmd)

    def test_gdb_stub_enabled_with_debug_flag(self):
        args = qemu_runner.build_parser().parse_args(["--debug", "kernel.elf"])
        cmd = qemu_runner.build_qemu_command(args, "kernel.bin")
        self.assertIn("-s", cmd)
        self.assertIn("-S", cmd)

    def test_timeout_resolution_defaults_and_overrides(self):
        self.assertEqual(qemu_runner.resolve_timeout_secs(None, {}), 0.0)
        self.assertEqual(qemu_runner.resolve_timeout_secs(None, {"ELYSIA_QEMU_TIMEOUT": ""}), 0.0)
        self.assertEqual(qemu_runner.resolve_timeout_secs(None, {"ELYSIA_QEMU_TIMEOUT": "300"}), 300.0)
        # Explicit --timeout 0 overrides env var.
        self.assertEqual(qemu_runner.resolve_timeout_secs(0, {"ELYSIA_QEMU_TIMEOUT": "300"}), 0.0)
        self.assertEqual(qemu_runner.resolve_timeout_secs(45, {"ELYSIA_QEMU_TIMEOUT": "300"}), 45.0)
        with self.assertRaises(ValueError):
            qemu_runner.resolve_timeout_secs(-1, {})
        with self.assertRaises(ValueError):
            qemu_runner.resolve_timeout_secs(float("inf"), {})
        with self.assertRaises(ValueError):
            qemu_runner.resolve_timeout_secs(None, {"ELYSIA_QEMU_TIMEOUT": "nope"})

    def test_run_command_with_timeout_exits_124_and_logs(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = qemu_runner.run_command_with_timeout(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                timeout_secs=0.2,
            )
        self.assertEqual(rc, 124)
        msg = stderr.getvalue()
        self.assertIn("timed out after", msg)
        self.assertIn("limit: 0.2s", msg)

    def test_run_command_with_timeout_propagates_normal_exit(self):
        self.assertEqual(
            qemu_runner.run_command_with_timeout(
                [sys.executable, "-c", "raise SystemExit(0)"],
                timeout_secs=5.0,
            ),
            0,
        )
        self.assertEqual(
            qemu_runner.run_command_with_timeout(
                [sys.executable, "-c", "raise SystemExit(7)"],
                timeout_secs=5.0,
            ),
            7,
        )


if __name__ == "__main__":
    unittest.main()
