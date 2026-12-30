#!/usr/bin/env python3
"""Unit tests for scripts/check-proof-drift.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "check-proof-drift.py"
SPEC = importlib.util.spec_from_file_location("check_proof_drift", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


class ProofDriftTests(unittest.TestCase):
    def _build_valid_tree(self, root: Path) -> Path:
        write(
            root,
            "Cargo.toml",
            '[workspace]\nmembers = ["crates/core/demo"]\nexclude = []\n',
        )
        write(root, "crates/core/demo/Cargo.toml", '[package]\nname = "demo"\n')
        write(
            root,
            "crates/core/demo/src/lib.rs",
            """
pub const PAGE_SIZE: usize = 0x1000;
pub const SHIFTED: u32 = 1 << 4;
pub struct RingState {
    pub head: usize,
}
pub fn push_item(r: &mut RingState) -> usize {
    r.head
}
""",
        )
        write(
            root,
            "formal/verus/demo_invariants.rs",
            """
pub spec const PAGE_SIZE: usize = 4096;
pub const SHIFTED: u32 = 16;
fn main() {}
""",
        )
        write(
            root,
            "formal/lean/Demo.lean",
            """
def PAGE_SIZE : Nat := 4096
theorem trivial_ok : True := by trivial
""",
        )
        return write(
            root,
            "formal/proof-manifest.toml",
            """
[ratchet]
max_unbound_proofs = 0
max_orphan_crates = 0

[[entry]]
proof = "formal/verus/demo_invariants.rs"
targets = ["crates/core/demo/src/lib.rs"]
symbols = ["RingState", "push_item"]
constants = { PAGE_SIZE = 4096, SHIFTED = 16 }
binding = "model-bound"

[[entry]]
proof = "formal/lean/Demo.lean"
targets = ["crates/core/demo/src/lib.rs"]
symbols = ["push_item"]
constants = { PAGE_SIZE = 4096 }
binding = "extracted"
""",
        )

    def test_valid_manifest_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["proofs_on_disk"], 2)
            self.assertEqual(stats["symbols_checked"], 3)
            self.assertEqual(stats["constants_checked"], 3)

    def test_uncovered_proof_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/verus/extra.rs", "fn main() {}\n")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("uncovered proof file" in e for e in errors))

    def test_stale_manifest_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            (root / "formal/lean/Demo.lean").unlink()
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("stale manifest entry" in e for e in errors))

    def test_missing_symbol_or_comment_only_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/src/lib.rs",
                "// pub fn push_item() {}\npub const PAGE_SIZE: usize = 4096;\npub const SHIFTED: u32 = 16;\npub struct RingState;\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("symbol 'push_item'" in e for e in errors))

    def test_constant_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/src/lib.rs",
                "pub const PAGE_SIZE: usize = 8192;\npub const SHIFTED: u32 = 16;\npub struct RingState;\npub fn push_item() {}\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("PAGE_SIZE" in e and "drift" in e for e in errors))

    def test_invalid_binding_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            txt = manifest.read_text(encoding="utf-8").replace('binding = "extracted"', 'binding = "bogus"')
            manifest.write_text(txt, encoding="utf-8")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("invalid binding" in e for e in errors))

    def test_orphan_crate_ratchet_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "crates/orphan/Cargo.toml", '[package]\nname = "orphan"\n')
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("orphan crate count" in e for e in errors))

    def test_unbound_ratchet_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/verus/unb.rs", "fn main() {}\n")
            txt = manifest.read_text(encoding="utf-8") + (
                '\n[[entry]]\nproof = "formal/verus/unb.rs"\ntargets = []\n'
                'symbols = []\nbinding = "model-bound"\n'
            )
            manifest.write_text(txt, encoding="utf-8")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("unbound proof count" in e for e in errors))

    def test_duplicate_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            txt = manifest.read_text(encoding="utf-8") + (
                '\n[[entry]]\nproof = "formal/verus/demo_invariants.rs"\n'
                'targets = ["crates/core/demo/src/lib.rs"]\nsymbols = []\nbinding = "direct"\n'
            )
            manifest.write_text(txt, encoding="utf-8")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("duplicate manifest entry" in e for e in errors))

    def test_dropin_manifest_loads_and_validates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/verus/extra_invariants.rs", "pub const EXTRA_CAP: u64 = 16;\nfn main() {}\n")
            write(root, "crates/core/demo/src/extra.rs", "pub const EXTRA_CAP: u64 = 16;\npub struct Extra;\n")
            write(
                root,
                "formal/proof-manifest.d/extra.toml",
                '[[entry]]\nproof = "formal/verus/extra_invariants.rs"\n'
                'targets = ["crates/core/demo/src/extra.rs"]\n'
                'symbols = ["Extra"]\nconstants = { EXTRA_CAP = 16 }\n'
                'binding = "model-bound"\n',
            )
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["manifest_entries"], 3)

    def test_dropin_manifest_rejects_ratchet_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "formal/proof-manifest.d/bad.toml",
                "[ratchet]\nmax_unbound_proofs = 99\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("must not define [ratchet]" in e for e in errors))

    def test_dropin_manifest_rejects_duplicate_proof(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "formal/proof-manifest.d/dup.toml",
                '[[entry]]\nproof = "formal/verus/demo_invariants.rs"\n'
                'targets = ["crates/core/demo/src/lib.rs"]\nsymbols = []\nbinding = "direct"\n',
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("duplicate manifest entry" in e for e in errors))

    def test_colocated_crate_proofs_and_manifest_validate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/formal/verus/colocated_inv.rs",
                "pub const COLO_LIMIT: usize = 64;\nfn main() {}\n",
            )
            write(
                root,
                "crates/core/demo/formal/lean/Colocated.lean",
                "def COLO_LIMIT : Nat := 64\ntheorem ok : True := by trivial\n",
            )
            write(
                root,
                "crates/core/demo/src/colo.rs",
                "pub const COLO_LIMIT: usize = 64;\npub fn colo_step() {}\n",
            )
            write(
                root,
                "crates/core/demo/formal/proof-manifest.toml",
                """
[[entry]]
proof = "crates/core/demo/formal/verus/colocated_inv.rs"
targets = ["crates/core/demo/src/colo.rs"]
symbols = ["colo_step"]
constants = { COLO_LIMIT = 64 }
binding = "model-bound"

[[entry]]
proof = "crates/core/demo/formal/lean/Colocated.lean"
targets = ["crates/core/demo/src/colo.rs"]
symbols = ["colo_step"]
constants = { COLO_LIMIT = 64 }
binding = "extracted"
""",
            )
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["proofs_on_disk"], 4)
            self.assertEqual(stats["manifest_entries"], 4)

    def test_colocated_manifest_uncovered_proof_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "crates/core/demo/formal/verus/orphan.rs", "fn main() {}\n")
            write(root, "crates/core/demo/formal/lean/Orphan.lean", "theorem t : True := by trivial\n")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(
                any("crates/core/demo/formal/verus/orphan.rs" in e and "uncovered" in e for e in errors)
            )
            self.assertTrue(
                any("crates/core/demo/formal/lean/Orphan.lean" in e and "uncovered" in e for e in errors)
            )

    def test_colocated_manifest_rejects_ratchet_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/formal/proof-manifest.toml",
                "[ratchet]\nmax_unbound_proofs = 99\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("must not define [ratchet]" in e for e in errors))

    def test_colocated_target_dir_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "crates/core/demo/target/formal/verus/ignored.rs", "fn main() {}\n")
            write(root, "crates/core/demo/target/formal/lean/Ignored.lean", "theorem t : True := by trivial\n")
            write(root, "crates/core/demo/target/formal/proof-manifest.toml", "[ratchet]\nmax_unbound_proofs = 99\n")
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["proofs_on_disk"], 2)

    def test_unified_proofs_manifest_relative_paths_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/proofs/verus/u_inv.rs",
                "pub const U_LIMIT: usize = 32;\nfn main() {}\n",
            )
            write(
                root,
                "crates/core/demo/proofs/lean/Unified.lean",
                "def U_LIMIT : Nat := 32\ntheorem ok : True := by trivial\n",
            )
            write(
                root,
                "crates/core/demo/src/uni.rs",
                "pub const U_LIMIT: usize = 32;\npub fn uni_step() {}\n",
            )
            write(
                root,
                "crates/core/demo/proofs/manifest.toml",
                """
[[entry]]
proof = "verus/u_inv.rs"
targets = ["../src/uni.rs"]
symbols = ["uni_step"]
constants = { U_LIMIT = 32 }
binding = "model-bound"

[[entry]]
proof = "lean/Unified.lean"
targets = ["../src/uni.rs"]
symbols = ["uni_step"]
constants = { U_LIMIT = 32 }
binding = "extracted"
""",
            )
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["proofs_on_disk"], 4)
            self.assertEqual(stats["manifest_entries"], 4)

    def test_unified_proofs_manifest_rejects_escape_and_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/proofs/verus/u_inv.rs",
                "fn main() {}\n",
            )
            write(
                root,
                "crates/core/demo/proofs/manifest.toml",
                """
[[entry]]
proof = "verus/u_inv.rs"
targets = ["../../../../../../etc/passwd"]
symbols = []
binding = "model-bound"
""",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("escapes repo root" in e for e in errors))

            write(
                root,
                "crates/core/demo/proofs/manifest.toml",
                "[ratchet]\nmax_unbound_proofs = 99\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("must not define [ratchet]" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
