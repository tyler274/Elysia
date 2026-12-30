#!/usr/bin/env python3
"""Cross-file constant parity checker for Elysia model-to-implementation refinement (DAB-216).

Parses exact integer constants declared in Verus specification files
(`formal/verus/*.rs`) and verifies they match the corresponding production Rust
constants in `crates/**/*.rs`. Fails closed on missing declarations, parse
errors, or numeric mismatches.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

# Each binding maps (verus_file, verus_const_name, rust_file, rust_const_name).
PARITY_BINDINGS: tuple[tuple[str, str, str, str], ...] = (
    # zswap
    (
        "crates/core/zswap/proofs/verus/zswap_mglru_invariants.rs",
        "PAGE_SIZE_BYTES",
        "crates/core/zswap/src/lib.rs",
        "PAGE_SIZE",
    ),
    # bpf
    (
        "crates/security/bpf/proofs/verus/bpf_verifier_invariants.rs",
        "DEFAULT_MAX_PRIVATE_STACK_SIZE",
        "crates/security/bpf/src/verifier.rs",
        "DEFAULT_MAX_STACK_SIZE",
    ),
    (
        "crates/security/bpf/proofs/verus/bpf_verifier_invariants.rs",
        "DEFAULT_ARENA_SIZE",
        "crates/security/bpf/src/verifier.rs",
        "DEFAULT_ARENA_SIZE",
    ),
    # vbs
    (
        "crates/virt/vbs/proofs/verus/vbs_compat_profile_invariants.rs",
        "PAGE_SIZE",
        "crates/virt/vbs/src/npt.rs",
        "PAGE_SIZE",
    ),
    # rdma
    (
        "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        "PINNED",
        "crates/net/rdma/src/pin.rs",
        "Pinned",
    ),
    (
        "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        "MAPPED",
        "crates/net/rdma/src/pin.rs",
        "Mapped",
    ),
    (
        "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        "REVOKING",
        "crates/net/rdma/src/pin.rs",
        "Revoking",
    ),
    (
        "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        "UNMAPPED",
        "crates/net/rdma/src/pin.rs",
        "Unmapped",
    ),
    (
        "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        "QUIESCED",
        "crates/net/rdma/src/pin.rs",
        "Quiesced",
    ),
    (
        "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        "RELEASED",
        "crates/net/rdma/src/pin.rs",
        "Released",
    ),
    # model-refinement framework
    (
        "crates/verification/model-refinement/proofs/verus/model_refinement_invariants.rs",
        "MAX_TRACE_STEPS",
        "crates/verification/model-refinement/src/lib.rs",
        "MAX_TRACE_STEPS",
    ),
    # elysia-zfs
    (
        "crates/zfs/elysia-zfs/proofs/verus/zfs_raidz_invariants.rs",
        "MAX_RAIDZ_DATA_COLS",
        "crates/zfs/elysia-zfs/src/raidz.rs",
        "MAX_RAIDZ_DATA_COLS",
    ),
)

_CONST_RE = re.compile(
    r"\b(?:pub\s+)?(?:spec\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[A-Za-z0-9_]+\s*=\s*([^;]+);"
)
_ENUM_VAR_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\s*=\s*([0-9_]+)\s*,")
_INT_SUFFIX_RE = re.compile(r"(u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|nat|int)$")


def _eval_int_expr(expr: str) -> int | None:
    """Safely evaluate a pure integer constant expression (supports +, -, *, <<, hex, underscores)."""
    cleaned = expr.strip()
    cleaned = _INT_SUFFIX_RE.sub("", cleaned).strip()
    cleaned = cleaned.replace("_", "")
    # Strip trailing numeric suffixes inside compound expressions (e.g. 1u64 << 12).
    cleaned = re.sub(r"([0-9a-fA-F])(?:u8|u16|u32|u64|u128|usize|nat|int)\b", r"\1", cleaned)
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None

    def _eval(node: ast.AST) -> int | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = _eval(node.operand)
            if v is None:
                return None
            return v if isinstance(node.op, ast.UAdd) else -v
        if isinstance(node, ast.BinOp) and isinstance(
            node.op, (ast.Add, ast.Sub, ast.Mult, ast.LShift, ast.RShift, ast.BitOr, ast.BitAnd)
        ):
            left = _eval(node.left)
            right = _eval(node.right)
            if left is None or right is None:
                return None
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.LShift):
                return left << right if 0 <= right <= 128 else None
            if isinstance(node.op, ast.RShift):
                return left >> right if 0 <= right <= 128 else None
            if isinstance(node.op, ast.BitOr):
                return left | right
            if isinstance(node.op, ast.BitAnd):
                return left & right
        return None

    return _eval(tree.body)


def extract_symbol_value(path: Path, name: str) -> int | None:
    """Extract numeric value of a const declaration or repr enum discriminant."""
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    for m in _CONST_RE.finditer(text):
        if m.group(1) == name:
            return _eval_int_expr(m.group(2))
    for m in _ENUM_VAR_RE.finditer(text):
        if m.group(1) == name:
            return _eval_int_expr(m.group(2))
    return None


def check_parity(
    repo_root: Path,
    bindings: tuple[tuple[str, str, str, str], ...] = PARITY_BINDINGS,
) -> tuple[list[str], int]:
    """Verify every binding in `bindings`. Returns (errors, checked_count)."""
    errors: list[str] = []
    checked = 0
    for verus_rel, verus_name, rust_rel, rust_name in bindings:
        v_path = repo_root / verus_rel
        r_path = repo_root / rust_rel
        v_val = extract_symbol_value(v_path, verus_name)
        r_val = extract_symbol_value(r_path, rust_name)
        if v_val is None:
            errors.append(f"missing or non-integer Verus constant {verus_name} in {verus_rel}")
            continue
        if r_val is None:
            errors.append(f"missing or non-integer Rust constant {rust_name} in {rust_rel}")
            continue
        checked += 1
        if v_val != r_val:
            errors.append(
                f"drift detected: {verus_rel}::{verus_name}={v_val} != {rust_rel}::{rust_name}={r_val}"
            )
    return errors, checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Verus-to-Rust constant parity.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    args = parser.parse_args(argv)
    errors, checked = check_parity(args.repo_root.resolve())
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"model-refinement-parity: OK (bindings={checked}/{len(PARITY_BINDINGS)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
