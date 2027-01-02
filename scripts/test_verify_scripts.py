#!/usr/bin/env python3
"""Offline CLI, syntax, and validation unit tests for Wave 31F scripts
(`verify_swap_stress_qemu.sh` and `verify_ovmf_swtpm_encrypted_rpool.sh`)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWAP_SCRIPT = ROOT / "scripts" / "verify_swap_stress_qemu.sh"
RPOOL_SCRIPT = ROOT / "scripts" / "verify_ovmf_swtpm_encrypted_rpool.sh"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=False)


class VerifyScriptsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.elysia_efi = self.tmp / "elysia.efi"
        self.philia_efi = self.tmp / "philia093.efi"
        self.rootfs = self.tmp / "rootfs.ext4"
        self.pool_img = self.tmp / "rpool.img"
        self.pool_img2 = self.tmp / "rpool2.img"
        self.key_file = self.tmp / "good.key"
        self.pcr_vals = self.tmp / "pcrs.bin"
        for p in (
            self.elysia_efi,
            self.philia_efi,
            self.rootfs,
            self.pool_img,
            self.pool_img2,
            self.key_file,
            self.pcr_vals,
        ):
            p.write_bytes(b"stub")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_bash_syntax(self) -> None:
        for script in (SWAP_SCRIPT, RPOOL_SCRIPT):
            res = _run(["bash", "-n", str(script)])
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_swap_help_and_dry_run_defaults(self) -> None:
        res_help = _run(["bash", str(SWAP_SCRIPT), "--help"])
        self.assertEqual(res_help.returncode, 0, msg=res_help.stderr)
        self.assertIn("--rootfs", res_help.stdout)
        self.assertIn("--smp", res_help.stdout)

        res = _run(
            ["bash", str(SWAP_SCRIPT), "--elysia-efi", str(self.elysia_efi), "--dry-run"]
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("rootfs=none", res.stdout)
        self.assertIn("smp=2", res.stdout)
        self.assertIn("ram_mib=128", res.stdout)
        self.assertIn("accel=auto", res.stdout)

    def test_swap_rootfs_and_smp_options(self) -> None:
        for smp in ("1", "2", "4"):
            res = _run(
                [
                    "bash",
                    str(SWAP_SCRIPT),
                    "--elysia-efi",
                    str(self.elysia_efi),
                    "--rootfs",
                    str(self.rootfs),
                    "--smp",
                    smp,
                    "--ram-mib",
                    "256",
                    "--accel",
                    "tcg",
                    "--timeout",
                    "45",
                    "--dry-run",
                ]
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn(f"rootfs={self.rootfs}", res.stdout)
            self.assertIn(f"smp={smp}", res.stdout)
            self.assertIn("ram_mib=256", res.stdout)

    def test_swap_rejects_invalid_args(self) -> None:
        bad_cases = [
            ["--elysia-efi", str(self.elysia_efi), "--smp", "0", "--dry-run"],
            ["--elysia-efi", str(self.elysia_efi), "--smp", "3", "--dry-run"],
            ["--elysia-efi", str(self.elysia_efi), "--smp", "8", "--dry-run"],
            ["--elysia-efi", str(self.elysia_efi), "--smp", "abc", "--dry-run"],
            ["--elysia-efi", str(self.elysia_efi), "--smp"],
            [
                "--elysia-efi",
                str(self.elysia_efi),
                "--rootfs",
                str(self.tmp / "missing.img"),
                "--dry-run",
            ],
            ["--elysia-efi", str(self.elysia_efi), "--ram-mib", "512", "--dry-run"],
            ["--elysia-efi", str(self.elysia_efi), "--timeout", "0", "--dry-run"],
            ["--bogus"],
        ]
        for args in bad_cases:
            with self.subTest(args=args):
                res = _run(["bash", str(SWAP_SCRIPT), *args])
                self.assertEqual(res.returncode, 2, msg=res.stdout + res.stderr)

    def test_rpool_help_and_pcr_mask_validation(self) -> None:
        res_help = _run(["bash", str(RPOOL_SCRIPT), "--help"])
        self.assertEqual(res_help.returncode, 0, msg=res_help.stderr)
        self.assertIn("--zfs-tpm-pcrs", res_help.stdout)
        self.assertIn("--only-case6", res_help.stdout)
        self.assertIn("--only-case7", res_help.stdout)

        for pcr_args in (["--zfs-tpm-pcrs=0,7"], ["--zfs-tpm-pcrs", "0,7"], ["--pcr-mask=0,7"]):
            with self.subTest(pcr_args=pcr_args):
                res = _run(
                    [
                        "bash",
                        str(RPOOL_SCRIPT),
                        "--elysia-efi",
                        str(self.elysia_efi),
                        "--philia093-efi",
                        str(self.philia_efi),
                        *pcr_args,
                        "--pcr-values",
                        str(self.pcr_vals),
                        "--dry-run",
                    ]
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertIn("mode=full", res.stdout)
                self.assertIn("pcr_mask=0,7", res.stdout)
                self.assertIn("case6=1", res.stdout)
                self.assertIn("case7=1", res.stdout)
                self.assertIn("case8=1", res.stdout)

        for bad_mask in ("", ",0", "0,", "0,,7", "24", "-1", "0,abc", "0,0"):
            with self.subTest(bad_mask=bad_mask):
                res = _run(
                    [
                        "bash",
                        str(RPOOL_SCRIPT),
                        "--elysia-efi",
                        str(self.elysia_efi),
                        "--philia093-efi",
                        str(self.philia_efi),
                        f"--zfs-tpm-pcrs={bad_mask}",
                        "--dry-run",
                    ]
                )
                self.assertEqual(res.returncode, 2, msg=res.stdout + res.stderr)

    def test_rpool_case6_and_case7_decoupled_modes(self) -> None:
        base_full = [
            "bash",
            str(RPOOL_SCRIPT),
            "--elysia-efi",
            str(self.elysia_efi),
            "--philia093-efi",
            str(self.philia_efi),
            "--dry-run",
        ]
        r_skip6 = _run([*base_full, "--skip-case6"])
        self.assertEqual(r_skip6.returncode, 0, msg=r_skip6.stderr)
        self.assertIn("case6=0", r_skip6.stdout)
        self.assertIn("case7=1", r_skip6.stdout)

        r_skip7 = _run([*base_full, "--skip-case7"])
        self.assertEqual(r_skip7.returncode, 0, msg=r_skip7.stderr)
        self.assertIn("case6=1", r_skip7.stdout)
        self.assertIn("case7=0", r_skip7.stdout)

        r_only6 = _run(
            ["bash", str(RPOOL_SCRIPT), "--only-case6", "--pool-img", str(self.pool_img), "--dry-run"]
        )
        self.assertEqual(r_only6.returncode, 0, msg=r_only6.stderr)
        self.assertIn("mode=only-case6", r_only6.stdout)
        self.assertIn("case6=1", r_only6.stdout)
        self.assertIn("case7=0", r_only6.stdout)

        r_only7 = _run(
            [
                "bash",
                str(RPOOL_SCRIPT),
                "--only-case7",
                "--pool-img",
                str(self.pool_img),
                "--key-file",
                str(self.key_file),
                "--dry-run",
            ]
        )
        self.assertEqual(r_only7.returncode, 0, msg=r_only7.stderr)
        self.assertIn("mode=only-case7", r_only7.stdout)
        self.assertIn("case6=0", r_only7.stdout)
        self.assertIn("case7=1", r_only7.stdout)

        r_only6_mirror = _run(
            [
                "bash",
                str(RPOOL_SCRIPT),
                "--only-case6",
                "--mirror",
                "--pool-img",
                str(self.pool_img),
                "--pool-img-2",
                str(self.pool_img2),
                "--dry-run",
            ]
        )
        self.assertEqual(r_only6_mirror.returncode, 0, msg=r_only6_mirror.stderr)
        self.assertIn("mode=only-case6", r_only6_mirror.stdout)
        self.assertIn("mirror=1", r_only6_mirror.stdout)

        conflicts = [
            ["--only-case6", "--gpt", "--pool-img", str(self.pool_img), "--dry-run"],
            ["--only-case7", "--gpt", "--pool-img", str(self.pool_img), "--key-file", str(self.key_file), "--dry-run"],
            ["--only-case6", "--mirror", "--pool-img", str(self.pool_img), "--dry-run"],
            ["--only-case6", "--only-case7", "--pool-img", str(self.pool_img), "--dry-run"],
            ["--only-case6", "--skip-case6", "--pool-img", str(self.pool_img), "--dry-run"],
            [
                "--only-case7",
                "--skip-case7",
                "--pool-img",
                str(self.pool_img),
                "--key-file",
                str(self.key_file),
                "--dry-run",
            ],
            ["--only-case6", "--dry-run"],
            ["--only-case7", "--pool-img", str(self.pool_img), "--dry-run"],
            [
                "--elysia-efi",
                str(self.elysia_efi),
                "--philia093-efi",
                str(self.philia_efi),
                "--pcr-values",
                str(self.pcr_vals),
                "--dry-run",
            ],
            ["--bus", "ide", "--dry-run"],
            ["--zfs-tpm-pcrs"],
        ]
        for args in conflicts:
            with self.subTest(args=args):
                res = _run(["bash", str(RPOOL_SCRIPT), *args])
                self.assertEqual(res.returncode, 2, msg=res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
