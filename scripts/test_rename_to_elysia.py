#!/usr/bin/env python3
"""Unit and integration tests for `scripts/rename-to-elysia.py`."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

SCRIPT_PATH = Path(__file__).resolve().parent / "rename-to-elysia.py"
REPO_ROOT = SCRIPT_PATH.parent.parent


def _load_module():
    spec = importlib.util.spec_from_file_location("rename_to_elysia", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["rename_to_elysia"] = mod
    spec.loader.exec_module(mod)
    return mod


renamer = _load_module()


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _commit_all(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "fixture"], check=True)


class RealRepoCoverageTests(unittest.TestCase):
    def test_all_crates_mapped_to_valid_domains(self) -> None:
        root_cargo = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        members = set(root_cargo["workspace"]["members"])
        crates_dirs: list[str] = []
        for entry in sorted((REPO_ROOT / "crates").iterdir()):
            if not entry.is_dir():
                continue
            if (entry / "Cargo.toml").is_file():
                crates_dirs.append(entry.relative_to(REPO_ROOT).as_posix())
            elif entry.name in renamer.DOMAIN_GROUPS:
                for sub in sorted(entry.iterdir()):
                    if sub.is_dir() and (sub / "Cargo.toml").is_file():
                        crates_dirs.append(sub.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(len(crates_dirs), 116)

        domain_set = set(renamer.DOMAIN_GROUPS)
        self.assertEqual(len(domain_set), 8)
        self.assertEqual(
            domain_set,
            {"core", "sched", "fs", "zfs", "net", "drivers", "security", "virt"},
        )

        # Fail-closed check: discover_renames(domain_grouped=True) raises on any unmapped crate.
        renames = renamer.discover_renames(REPO_ROOT, pilot_fs_only=False, domain_grouped=True)
        seen_new_paths: set[str] = set()
        for item in renames:
            self.assertNotIn(item.new_path, seen_new_paths, f"path collision: {item.new_path}")
            seen_new_paths.add(item.new_path)
            if item.old_path.startswith("crates/") or item.old_path == "libkernel":
                parts = item.new_path.split("/")
                self.assertEqual(len(parts), 3, item.new_path)
                self.assertEqual(parts[0], "crates")
                self.assertIn(parts[1], domain_set)
                self.assertEqual(parts[2], item.new_pkg)

        # Already-moved crates under crates/{fs,zfs,sched,security,virt}/ are skipped
        # as idempotent no-ops; crates/elysia is preserved for Trusted Publishing.
        moved = [
            p
            for p in crates_dirs
            if p.split("/")[0] == "crates"
            and len(p.split("/")) == 3
            and p.split("/")[1] in {"fs", "zfs", "sched", "security", "virt"}
        ]
        self.assertEqual(len(moved), 56)
        self.assertEqual(len(renames), 62)

        # Every crate under crates/ is preserved (crates/elysia), already domain-grouped, or queued.
        discovered_old = {r.old_path for r in renames}
        for rel in crates_dirs:
            if rel in renamer.PRESERVED_PATHS:
                self.assertNotIn(rel, discovered_old)
            elif rel in moved:
                self.assertNotIn(rel, discovered_old)
            else:
                self.assertIn(rel, discovered_old, f"unmoved crate under crates/: {rel}")
                self.assertTrue(rel in members or (REPO_ROOT / rel / "Cargo.toml").is_file())

    def test_fs_pilot_converged_under_crates_fs(self) -> None:
        dom_pilot = renamer.discover_renames(REPO_ROOT, pilot_fs_only=True, domain_grouped=True)
        self.assertEqual(dom_pilot, [])
        for name in (
            "fs-anon",
            "fs-cgroup",
            "fs-dev",
            "fs-ext4",
            "fs-fat32",
            "fs-overlay",
            "fs-squashfs",
            "fs-sys",
            "fs-tmpfs",
        ):
            self.assertTrue((REPO_ROOT / "crates/fs" / name / "Cargo.toml").is_file(), name)
            self.assertFalse((REPO_ROOT / "crates" / f"libkernel-{name}").exists(), name)


class ReplacerUnitTests(unittest.TestCase):
    def test_separate_maps_and_url_preservation(self) -> None:
        items = [
            renamer.CrateRename(
                old_path="libkernel",
                new_path="crates/core/elysia-lib",
                old_pkg="libkernel",
                new_pkg="elysia-lib",
                is_workspace_member=True,
                is_fs_pilot=False,
            ),
            renamer.CrateRename(
                old_path="crates/libkernel-core",
                new_path="crates/core/elysia-core",
                old_pkg="libkernel-core",
                new_pkg="elysia-core",
                is_workspace_member=True,
                is_fs_pilot=False,
            ),
        ]
        cargo_pat, path_map, pkg_map = renamer._build_replacer(
            items, is_cargo_toml=True, is_rust_source=False
        )
        rust_pat, _, rust_map = renamer._build_replacer(
            items, is_cargo_toml=False, is_rust_source=True
        )

        cargo_in = (
            'members = ["libkernel", "crates/libkernel-core"]\n'
            'libkernel = { path = "libkernel" }\n'
            'libkernel-core = { path = "crates/libkernel-core" }\n'
        )
        cargo_out, _ = renamer._replace_preserving_urls(cargo_in, cargo_pat, path_map, pkg_map)
        self.assertIn('members = ["crates/core/elysia-lib", "crates/core/elysia-core"]', cargo_out)
        self.assertIn('elysia-lib = { path = "crates/core/elysia-lib" }', cargo_out)
        self.assertIn('elysia-core = { path = "crates/core/elysia-core" }', cargo_out)

        rust_in = (
            "use libkernel::foo;\n"
            "use libkernel_core::bar;\n"
            "// https://github.com/hexagonal-sun/moss-kernel\n"
            "// https://github.com/tyler274/moss-kernel.git\n"
            '// crates/libkernel-core/src/lib.rs\n'
        )
        rust_out, _ = renamer._replace_preserving_urls(rust_in, rust_pat, path_map, rust_map)
        self.assertIn("use elysia_lib::foo;", rust_out)
        self.assertIn("use elysia_core::bar;", rust_out)
        self.assertIn("https://github.com/hexagonal-sun/moss-kernel", rust_out)
        self.assertIn("https://github.com/tyler274/moss-kernel.git", rust_out)
        self.assertIn("// crates/core/elysia-core/src/lib.rs", rust_out)

    def test_cargo_path_rewriting_handles_depth_and_subdirs(self) -> None:
        path_map = {
            "crates/libkernel-core": "crates/core/elysia-core",
            "crates/libkernel-fd-table": "crates/core/fd-table",
            "crates/libkernel-security": "crates/security/security",
            "crates/libkernel-bpf": "crates/security/bpf",
            "crates/libkernel-bpf-jit": "crates/security/bpf-jit",
            "crates/moss-zfs": "crates/zfs/elysia-zfs",
            "crates/drm": "crates/drivers/drm",
            "moss-macros": "elysia-macros",
        }
        self.assertEqual(
            renamer._rewrite_cargo_path_value("crates/drm", "", "", path_map),
            "crates/drivers/drm",
        )
        self.assertEqual(
            renamer._rewrite_cargo_path_value(
                "../libkernel-bpf", "crates/libkernel-bpf-jit", "crates/security/bpf-jit", path_map
            ),
            "../bpf",
        )
        self.assertEqual(
            renamer._rewrite_cargo_path_value(
                "../libkernel-security", "crates/libkernel-fd-table", "crates/core/fd-table", path_map
            ),
            "../../security/security",
        )
        self.assertEqual(
            renamer._rewrite_cargo_path_value(
                "../../moss-macros", "crates/libkernel-core", "crates/core/elysia-core", path_map
            ),
            "../../../elysia-macros",
        )
        self.assertIsNone(
            renamer._rewrite_cargo_path_value(
                "..", "crates/moss-zfs/fuzz", "crates/zfs/elysia-zfs/fuzz", path_map
            )
        )
        self.assertEqual(
            renamer._rewrite_cargo_path_value(
                "../../external-dep", "crates/libkernel-core", "crates/core/elysia-core", path_map
            ),
            "../../../external-dep",
        )
        self.assertIsNone(
            renamer._rewrite_cargo_path_value(
                "src/main.rs", "crates/libkernel-core", "crates/core/elysia-core", path_map
            )
        )

    def test_unmapped_crate_fails_closed_in_domain_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            _write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/mystery-crate"]\n')
            _write(
                root,
                "crates/mystery-crate/Cargo.toml",
                '[package]\nname = "mystery-crate"\nversion = "0.1.0"\n',
            )
            with self.assertRaisesRegex(ValueError, "unmapped crate"):
                renamer.discover_renames(root, domain_grouped=True)


class TempRepoApplyTests(unittest.TestCase):
    def test_pilot_fs_domain_grouped_apply_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/libkernel-fs-ext4", "crates/libkernel-core"]\n',
            )
            _write(
                root,
                "crates/libkernel-fs-ext4/Cargo.toml",
                '[package]\nname = "libkernel-fs-ext4"\nversion = "0.1.0"\n',
            )
            _write(root, "crates/libkernel-fs-ext4/src/lib.rs", "pub fn fs() {}\n")
            _write(
                root,
                "crates/libkernel-core/Cargo.toml",
                '[package]\nname = "libkernel-core"\nversion = "0.1.0"\n',
            )
            _commit_all(root)

            rc = renamer.run(root, apply=True, pilot_fs_only=True, domain_grouped=True)
            self.assertEqual(rc, 0)
            self.assertTrue((root / "crates/fs/fs-ext4/Cargo.toml").is_file())
            self.assertFalse((root / "crates/libkernel-fs-ext4").exists())
            self.assertTrue((root / "crates/libkernel-core/Cargo.toml").is_file())
            self.assertIn(
                'members = ["crates/fs/fs-ext4", "crates/libkernel-core"]',
                (root / "Cargo.toml").read_text(encoding="utf-8"),
            )
            self.assertIn(
                'name = "fs-ext4"',
                (root / "crates/fs/fs-ext4/Cargo.toml").read_text(encoding="utf-8"),
            )

            # Second run must be a true idempotent no-op.
            self.assertEqual(
                renamer.discover_renames(root, pilot_fs_only=True, domain_grouped=True),
                [],
            )

    def test_full_domain_grouped_apply_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = [\n'
                '  "libkernel",\n'
                '  "moss-macros",\n'
                '  "uefi-stub",\n'
                '  "usertest",\n'
                '  "crates/libkernel-core",\n'
                '  "crates/libkernel-security",\n'
                '  "crates/libkernel-fd-table",\n'
                '  "crates/drm",\n'
                ']\n'
                '[dependencies]\n'
                'libkernel = { path = "libkernel" }\n'
                'drm = { path = "crates/drm" }\n',
            )
            _write(root, "libkernel/Cargo.toml", '[package]\nname = "libkernel"\nversion = "0.1.0"\n')
            _write(root, "libkernel/src/lib.rs", "pub fn k() {}\n")
            _write(root, "moss-macros/Cargo.toml", '[package]\nname = "moss-macros"\nversion = "0.1.0"\n')
            _write(root, "uefi-stub/Cargo.toml", '[package]\nname = "moss-uefi"\nversion = "0.1.0"\n')
            _write(root, "usertest/Cargo.toml", '[package]\nname = "usertest"\nversion = "0.1.0"\n')
            _write(
                root,
                "crates/libkernel-core/Cargo.toml",
                '[package]\nname = "libkernel-core"\nversion = "0.1.0"\n'
                '[dependencies]\nmoss-macros = { path = "../../moss-macros" }\n',
            )
            _write(
                root,
                "crates/libkernel-security/Cargo.toml",
                '[package]\nname = "libkernel-security"\nversion = "0.1.0"\n',
            )
            _write(
                root,
                "crates/libkernel-fd-table/Cargo.toml",
                '[package]\nname = "libkernel-fd-table"\nversion = "0.1.0"\n'
                '[dependencies]\nlibkernel-security = { path = "../libkernel-security" }\n',
            )
            _write(root, "crates/drm/Cargo.toml", '[package]\nname = "drm"\nversion = "0.1.0"\n')
            _write(root, "crates/moss-zfs/Cargo.toml", '[package]\nname = "moss-zfs"\nversion = "0.1.0"\n')
            _write(
                root,
                "crates/moss-zfs/fuzz/Cargo.toml",
                '[package]\nname = "moss-zfs-fuzz"\nversion = "0.1.0"\n'
                '[dependencies]\nmoss-zfs = { path = "..", features = ["std"] }\n',
            )
            _write(
                root,
                "src/main.rs",
                "use libkernel::k;\n"
                "// https://github.com/hexagonal-sun/moss-kernel\n"
                "// https://github.com/tyler274/moss-kernel.git\n",
            )
            _commit_all(root)

            rc = renamer.run(root, apply=True, pilot_fs_only=False, domain_grouped=True)
            self.assertEqual(rc, 0)

            self.assertTrue((root / "crates/core/elysia-lib/Cargo.toml").is_file())
            self.assertTrue((root / "crates/core/elysia-core/Cargo.toml").is_file())
            self.assertTrue((root / "crates/core/fd-table/Cargo.toml").is_file())
            self.assertTrue((root / "crates/security/security/Cargo.toml").is_file())
            self.assertTrue((root / "crates/drivers/drm/Cargo.toml").is_file())
            self.assertTrue((root / "crates/zfs/moss-zfs/fuzz/Cargo.toml").is_file())
            self.assertTrue((root / "elysia-macros/Cargo.toml").is_file())
            self.assertTrue((root / "uefi-stub/Cargo.toml").is_file())
            self.assertTrue((root / "usertest/Cargo.toml").is_file())

            self.assertIn(
                'elysia-macros = { path = "../../../elysia-macros" }',
                (root / "crates/core/elysia-core/Cargo.toml").read_text(encoding="utf-8"),
            )
            self.assertIn(
                'security = { path = "../../security/security" }',
                (root / "crates/core/fd-table/Cargo.toml").read_text(encoding="utf-8"),
            )
            self.assertIn(
                'moss-zfs = { path = "..", features = ["std"] }',
                (root / "crates/zfs/moss-zfs/fuzz/Cargo.toml").read_text(encoding="utf-8"),
            )
            self.assertIn(
                'drm = { path = "crates/drivers/drm" }',
                (root / "Cargo.toml").read_text(encoding="utf-8"),
            )
            main_rs = (root / "src/main.rs").read_text(encoding="utf-8")
            self.assertIn("use elysia_lib::k;", main_rs)
            self.assertIn("https://github.com/hexagonal-sun/moss-kernel", main_rs)
            self.assertIn("https://github.com/tyler274/moss-kernel.git", main_rs)

            # Second run must be a true idempotent no-op (including standalone nested crate).
            self.assertEqual(
                renamer.discover_renames(root, pilot_fs_only=False, domain_grouped=True),
                [],
            )


if __name__ == "__main__":
    unittest.main()
