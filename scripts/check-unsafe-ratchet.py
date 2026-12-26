#!/usr/bin/env python3
"""Fail-closed monotonic unsafe-code and SAFETY-comment ratchet for Elysia.

Verifies `formal/unsafe-ratchet.json` (`elysian-unsafe-ratchet/v1`) using Python stdlib only:
- No crate marked `require_forbid = true` may drop `#![forbid(unsafe_code)]` or gain `unsafe`.
- No crate or repo total may exceed its baseline counts for `unsafe` blocks, fns, impls,
  traits, externs, code lines, or missing `SAFETY:` / `# Safety` notes.
- Newly added crates must enforce `#![forbid(unsafe_code)]` on all present targets and
  contain zero production `unsafe` items.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SKIP_DIRS = {
    ".git",
    "target",
    "node_modules",
    "3rd_party",
    "external_test_suites",
    "formal",
    "fakes",
    "fakes-debug",
    "contrib",
    "doc",
    "docs",
    "test",
    "tests",
    "benches",
    "examples",
}


def tokenize_rust(src: str) -> list[tuple[str, str, int]]:
    i = 0
    n = len(src)
    line = 1
    out: list[tuple[str, str, int]] = []
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            if c == "\n":
                line += 1
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j == -1 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src[j] == "\n":
                    line += 1
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            i = j
            continue
        if c == "r" or (c in "bc" and i + 1 < n and src[i + 1] == "r"):
            k = i + (2 if c in "bc" else 1)
            hashes = 0
            while k < n and src[k] == "#":
                hashes += 1
                k += 1
            if k < n and src[k] == '"':
                end_pat = '"' + ("#" * hashes)
                end = src.find(end_pat, k + 1)
                end = n if end == -1 else end + len(end_pat)
                line += src.count("\n", i, end)
                i = end
                continue
        if c == '"' or (c in "bc" and i + 1 < n and src[i + 1] == '"'):
            j = i + (2 if c in "bc" else 1)
            while j < n:
                if src[j] == "\\":
                    if j + 1 < n and src[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if src[j] == "\n":
                    line += 1
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            i = j
            continue
        if c == "'" or (c == "b" and i + 1 < n and src[i + 1] == "'"):
            k = i + (2 if c == "b" else 1)
            if k < n and src[k] == "\\":
                j = k + 2
                while j < min(n, k + 12) and src[j] not in "'\n":
                    j += 1
                if j < n and src[j] == "'":
                    i = j + 1
                    continue
            elif k + 1 < n and src[k + 1] == "'":
                i = k + 2
                continue
            out.append(("punct", src[i:k], line))
            i = k
            continue
        if c == "r" and i + 1 < n and src[i + 1] == "#":
            j = i + 2
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            if j > i + 2:
                out.append(("ident", src[i:j], line))
                i = j
                continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            out.append(("ident", src[i:j], line))
            i = j
            continue
        if c.isdigit():
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            out.append(("num", src[i:j], line))
            i = j
            continue
        out.append(("punct", c, line))
        i += 1
    return out


def cfg_test_mask(tokens: list[tuple[str, str, int]]) -> list[bool]:
    mask = [False] * len(tokens)
    i = 0
    while i < len(tokens):
        if (
            i + 5 < len(tokens)
            and tokens[i][1] == "#"
            and tokens[i + 1][1] == "["
            and tokens[i + 2][1] == "cfg"
            and tokens[i + 3][1] == "("
            and tokens[i + 4][1] == "test"
            and tokens[i + 5][1] == ")"
        ):
            j = i + 6
            while j < len(tokens) and tokens[j][1] != "]":
                j += 1
            if j < len(tokens):
                j += 1
            while j < len(tokens) and tokens[j][1] == "#":
                d = 0
                j += 1
                while j < len(tokens):
                    if tokens[j][1] == "[":
                        d += 1
                    elif tokens[j][1] == "]":
                        d = max(0, d - 1)
                        if d == 0:
                            j += 1
                            break
                    j += 1
            k = j
            while k < len(tokens) and tokens[k][1] not in ("{", ";"):
                k += 1
            if k < len(tokens) and tokens[k][1] == "{":
                depth = 1
                m = k + 1
                while m < len(tokens) and depth > 0:
                    if tokens[m][1] == "{":
                        depth += 1
                    elif tokens[m][1] == "}":
                        depth -= 1
                    mask[m] = True
                    m += 1
                i = m
                continue
            if k < len(tokens):
                i = k + 1
                continue
        i += 1
    return mask


def has_forbid(tokens: list[tuple[str, str, int]]) -> bool:
    for i in range(len(tokens) - 6):
        if [t[1] for t in tokens[i : i + 7]] == [
            "#",
            "!",
            "[",
            "forbid",
            "(",
            "unsafe_code",
            ")",
        ]:
            return True
    return False


def has_safety_comment(lines: list[str], ln: int) -> bool:
    if ln == 0 or not lines:
        return False
    idx = min(ln - 1, len(lines) - 1)
    if "safety:" in lines[idx].lower() or "# safety" in lines[idx].lower():
        return True
    non_header = 0
    i = idx
    steps = 0
    while i > 0 and steps < 12:
        i -= 1
        steps += 1
        tr = lines[i].strip()
        lo = tr.lower()
        if "safety:" in lo or "# safety" in lo:
            return True
        if (
            not tr
            or tr.startswith("//")
            or tr.startswith("/*")
            or tr.startswith("*")
            or tr.startswith("#[")
        ):
            continue
        if "unsafe" in tr or tr.endswith("}") or tr.endswith(";"):
            break
        non_header += 1
        if non_header > 2:
            break
    return False


def is_fn_ptr_ctx(tokens: list[tuple[str, str, int]], i: int) -> bool:
    if i == 0:
        return False
    prev = tokens[i - 1][1]
    return prev in (":", "=", "(", ",", "<", "[", ">") and (
        prev != ">" or (i >= 2 and tokens[i - 2][1] == "-")
    )


def find_closing_brace(tokens: list[tuple[str, str, int]], open_idx: int) -> int:
    depth = 1
    end_line = tokens[open_idx][2]
    m = open_idx + 1
    while m < len(tokens) and depth > 0:
        if tokens[m][1] == "{":
            depth += 1
        elif tokens[m][1] == "}":
            depth -= 1
        end_line = tokens[m][2]
        m += 1
    return end_line


def add_code_lines(lines: list[str], s: set[int], start: int, end: int) -> None:
    for ln in range(start, end + 1):
        if 1 <= ln <= len(lines):
            tr = lines[ln - 1].strip()
            if tr and not tr.startswith("//"):
                s.add(ln)


def scan_repo(root: Path) -> tuple[dict[str, dict[str, int | bool]], dict[str, int]]:
    crates: dict[str, dict[str, int | bool]] = {}
    roots: dict[str, dict[str, bool]] = {}
    for cur, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if not name.endswith(".rs"):
                continue
            full = Path(cur) / name
            rel = full.relative_to(root).as_posix()
            # find crate root
            d = full.parent
            crate = "."
            while d >= root:
                if (d / "Cargo.toml").is_file():
                    crate = d.relative_to(root).as_posix() or "."
                    break
                if d == root:
                    break
                d = d.parent
            src = full.read_text(encoding="utf-8", errors="replace")
            lines = src.splitlines()
            tokens = tokenize_rust(src)
            mask = cfg_test_mask(tokens)
            forbid = has_forbid(tokens)

            st = crates.setdefault(
                crate,
                {
                    "all_targets_forbid": False,
                    "unsafe_blocks": 0,
                    "unsafe_fns": 0,
                    "unsafe_impls": 0,
                    "unsafe_traits": 0,
                    "unsafe_externs": 0,
                    "unsafe_lines": 0,
                    "missing_safety": 0,
                },
            )
            rf = roots.setdefault(
                crate,
                {
                    "has_lib": False,
                    "lib_forbid": False,
                    "has_main": False,
                    "main_forbid": False,
                },
            )
            if rel.endswith("src/lib.rs"):
                rf["has_lib"] = True
                rf["lib_forbid"] = rf["lib_forbid"] or forbid
            elif rel.endswith("src/main.rs"):
                rf["has_main"] = True
                rf["main_forbid"] = rf["main_forbid"] or forbid

            ulines: set[int] = set()
            for i, (kind, txt, ln) in enumerate(tokens):
                if mask[i] or kind != "ident" or txt != "unsafe":
                    continue
                nxt = tokens[i + 1][1] if i + 1 < len(tokens) else ""
                if nxt == "{":
                    st["unsafe_blocks"] = int(st["unsafe_blocks"]) + 1
                    end_ln = find_closing_brace(tokens, i + 1)
                    add_code_lines(lines, ulines, tokens[i + 1][2], end_ln)
                    if not has_safety_comment(lines, ln):
                        st["missing_safety"] = int(st["missing_safety"]) + 1
                elif nxt in ("fn", "extern", "const", "async"):
                    if is_fn_ptr_ctx(tokens, i):
                        continue
                    is_fn = nxt == "fn"
                    has_ext = False
                    if not is_fn:
                        for la in range(i + 1, min(i + 5, len(tokens))):
                            if tokens[la][1] == "fn":
                                is_fn = True
                                break
                            if tokens[la][1] == "{":
                                has_ext = nxt == "extern"
                                break
                    k = i + 1
                    while k < len(tokens) and tokens[k][1] not in ("{", ";"):
                        k += 1
                    if is_fn:
                        st["unsafe_fns"] = int(st["unsafe_fns"]) + 1
                        end_ln = (
                            find_closing_brace(tokens, k)
                            if k < len(tokens) and tokens[k][1] == "{"
                            else ln
                        )
                        add_code_lines(lines, ulines, ln, end_ln)
                        if not has_safety_comment(lines, ln):
                            st["missing_safety"] = int(st["missing_safety"]) + 1
                    elif has_ext or nxt == "extern":
                        st["unsafe_externs"] = int(st["unsafe_externs"]) + 1
                        end_ln = (
                            find_closing_brace(tokens, k)
                            if k < len(tokens) and tokens[k][1] == "{"
                            else ln
                        )
                        add_code_lines(lines, ulines, ln, end_ln)
                        if not has_safety_comment(lines, ln):
                            st["missing_safety"] = int(st["missing_safety"]) + 1
                elif nxt == "impl":
                    st["unsafe_impls"] = int(st["unsafe_impls"]) + 1
                    k = i + 1
                    while k < len(tokens) and tokens[k][1] not in ("{", ";"):
                        k += 1
                    end_ln = (
                        find_closing_brace(tokens, k)
                        if k < len(tokens) and tokens[k][1] == "{"
                        else ln
                    )
                    add_code_lines(lines, ulines, ln, end_ln)
                    if not has_safety_comment(lines, ln):
                        st["missing_safety"] = int(st["missing_safety"]) + 1
                elif nxt == "trait":
                    st["unsafe_traits"] = int(st["unsafe_traits"]) + 1
                    ulines.add(ln)
            st["unsafe_lines"] = int(st["unsafe_lines"]) + len(ulines)

    totals = {
        "unsafe_blocks": 0,
        "unsafe_fns": 0,
        "unsafe_impls": 0,
        "unsafe_traits": 0,
        "unsafe_externs": 0,
        "unsafe_lines": 0,
        "missing_safety": 0,
    }
    for ck, st in crates.items():
        rf = roots[ck]
        any_root = rf["has_lib"] or rf["has_main"]
        st["all_targets_forbid"] = (
            any_root
            and (not rf["has_lib"] or rf["lib_forbid"])
            and (not rf["has_main"] or rf["main_forbid"])
        )
        for key in totals:
            totals[key] += int(st[key])
    return crates, totals


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    baseline_path = root / "formal" / "unsafe-ratchet.json"
    doc = json.loads(baseline_path.read_text(encoding="utf-8"))
    if doc.get("schema") != "elysian-unsafe-ratchet/v1":
        print(f"FAIL: unexpected schema {doc.get('schema')}", file=sys.stderr)
        return 1
    repo_base = doc["repos"]["Elysia"]
    crates, totals = scan_repo(root)
    violations: list[str] = []

    fields = (
        ("unsafe_blocks", "max_unsafe_blocks"),
        ("unsafe_fns", "max_unsafe_fns"),
        ("unsafe_impls", "max_unsafe_impls"),
        ("unsafe_traits", "max_unsafe_traits"),
        ("unsafe_externs", "max_unsafe_externs"),
        ("unsafe_lines", "max_unsafe_lines"),
        ("missing_safety", "max_missing_safety"),
    )

    for ck, actual in sorted(crates.items()):
        limit = repo_base["crates"].get(ck)
        items = sum(
            int(actual[k])
            for k in (
                "unsafe_blocks",
                "unsafe_fns",
                "unsafe_impls",
                "unsafe_traits",
                "unsafe_externs",
            )
        )
        if limit is None:
            if not actual["all_targets_forbid"] or items > 0:
                violations.append(
                    f"[{ck}] new crate not in baseline is not pure-safe"
                )
            continue
        if limit["require_forbid"] and (not actual["all_targets_forbid"] or items > 0):
            violations.append(f"[{ck}] dropped #![forbid(unsafe_code)] or added unsafe")
        for ak, lk in fields:
            if int(actual[ak]) > int(limit[lk]):
                violations.append(f"[{ck}] {ak} regressed: {actual[ak]} > {limit[lk]}")

    for ak, lk in fields:
        if totals[ak] > int(repo_base["totals"][lk]):
            violations.append(
                f"[<repo>] {ak} regressed: {totals[ak]} > {repo_base['totals'][lk]}"
            )

    if violations:
        for v in violations:
            print(f"FAIL: {v}", file=sys.stderr)
        return 1
    print(
        "OK: Elysia passed unsafe ratchet "
        f"(crates={len(crates)}, blk={totals['unsafe_blocks']}, fn={totals['unsafe_fns']}, "
        f"impl={totals['unsafe_impls']}, ln={totals['unsafe_lines']}, "
        f"nosaf={totals['missing_safety']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
