#!/usr/bin/env python3
"""Scheduled clean-room multi-upstream advisory watch CI driver (DAB-1404).

Covers all 6 upstream families (`linux`, `bcachefs`, `openzfs`, `freebsd`,
`openbsd`, `ecosystem`) with strict metadata-only boundaries (zero GPL/CDDL
source copied), bounded HTTPS timeouts, `<UNTRUSTED_ADVISORY>` taint fencing,
and fail-closed enforcement for uncovered HIGH/CRITICAL advisories against
`security-ratchet.json` and `upstream-cve-ratchet.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

FAMILIES = ("linux", "bcachefs", "openzfs", "freebsd", "openbsd", "ecosystem")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
HIGH_SEVERITIES = ("HIGH", "CRITICAL")
CLASSIFICATIONS = (
    "MEMORY_SAFETY_PREVENTED",
    "LOGIC_OR_CONCURRENCY_RELEVANT",
    "PERF_OPTIMIZATION_CANDIDATE",
    "NOT_APPLICABLE",
)
KINDS = (
    "memory_safety",
    "logic_defect",
    "concurrency_race",
    "perf_improvement",
    "out_of_scope",
)

SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
MAX_ADVISORY_ID_BYTES = 64
MAX_SUBSYSTEM_BYTES = 64
MAX_SUMMARY_BYTES = 4096
MAX_COPIED_SOURCE_LINES = 0
MAX_HTTP_TIMEOUT_SECS = 30
MAX_HTTP_BYTES = 1_048_576

# Metadata-only public advisory endpoints (zero source tarballs or patches).
DEFAULT_LIVE_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("linux", "https://api.osv.dev/v1/vulns/"),
    ("bcachefs", "https://api.github.com/repos/koverstreet/bcachefs-tools/releases/latest"),
    ("openzfs", "https://api.github.com/repos/openzfs/zfs/releases/latest"),
    ("freebsd", "https://www.freebsd.org/security/advisories.xml"),
    ("openbsd", "https://www.openbsd.org/errata77.html"),
    ("ecosystem", "https://rustsec.org/advisories/"),
)

DEFAULT_OWNERS: dict[tuple[str, str], tuple[str, str]] = {
    ("linux", "mm"): ("tyler274/Elysia", "crates/core/memory"),
    ("linux", "xfs"): ("tyler274/Elysia", "crates/fs/fs-xfs"),
    ("linux", "f2fs"): ("tyler274/Elysia", "crates/fs/fs-f2fs"),
    ("linux", "io_uring"): ("tyler274/Elysia", "crates/security/security"),
    ("linux", "net"): ("tyler274/Elysia", "crates/net/net-fw"),
    ("bcachefs", "btree"): ("tyler274/Elysia", "crates/zfs/elysia-zfs"),
    ("openzfs", "dmu"): ("tyler274/Elysia", "crates/zfs/elysia-zfs"),
    ("openzfs", "ioctl"): ("tyler274/Elysia", "crates/security/cve-proofs"),
    ("freebsd", "capsicum"): ("tyler274/Elysia", "crates/security/caps"),
    ("freebsd", "zfs"): ("tyler274/Elysia", "crates/security/cve-proofs"),
    ("openbsd", "pinsyscalls"): ("tyler274/Elysia", "crates/security/security"),
    ("ecosystem", "linker"): ("tyler274/ElyLD", "crates/elyld-elf"),
    ("ecosystem", "allocator"): ("tyler274/ElyMalloc", "rust/crates/elymalloc-core"),
    ("ecosystem", "bootloader"): ("tyler274/PhiLia093", "crates/bls"),
}


class WatchError(ValueError):
    """Fail-closed validation or policy error."""


def is_safe_slug(raw: str, max_len: int) -> bool:
    """Validate ASCII-only identifier slugs (supports FreeBSD ':' advisory IDs)."""
    if not isinstance(raw, str):
        return False
    encoded = raw.encode("utf-8")
    return 0 < len(encoded) <= max_len and bool(SAFE_SLUG_RE.match(raw))


def sanitize_untrusted_summary(raw: str) -> str:
    """Strip control characters and reject `</UNTRUSTED_` delimiter spoofing."""
    if not isinstance(raw, str):
        raise WatchError("summary must be a string")
    raw_bytes = raw.encode("utf-8")
    if not raw_bytes or len(raw_bytes) > MAX_SUMMARY_BYTES:
        raise WatchError("summary is empty or exceeds MAX_SUMMARY_BYTES")
    cleaned = "".join(ch for ch in raw if ch in (" ", "\t") or ord(ch) >= 0x20 and ord(ch) != 0x7F)
    if not cleaned.strip():
        raise WatchError("summary is blank after control-char stripping")
    if "</UNTRUSTED_" in cleaned.upper():
        raise WatchError("delimiter spoof detected in untrusted advisory summary")
    # Keep emitted digests strictly free of Unicode em dashes.
    return cleaned.replace("\u2014", "-")


def classify_advisory(kind: str, subsystem_present: bool, rust_forbid_unsafe: bool) -> str:
    """Mirror the deterministic 4-way classifier from `elysian-upstream-watch`."""
    if kind not in KINDS:
        raise WatchError(f"unknown advisory kind: {kind!r}")
    if not subsystem_present or kind == "out_of_scope":
        return "NOT_APPLICABLE"
    if kind == "memory_safety" and rust_forbid_unsafe:
        return "MEMORY_SAFETY_PREVENTED"
    if kind == "perf_improvement":
        return "PERF_OPTIMIZATION_CANDIDATE"
    return "LOGIC_OR_CONCURRENCY_RELEVANT"


def resolve_owner(family: str, subsystem: str) -> tuple[str, str]:
    """Resolve owning `(repo, crate)` for `(family, subsystem)`."""
    return DEFAULT_OWNERS.get(
        (family, subsystem),
        ("tyler274/elysian-realm", "crates/elysian-upstream-watch"),
    )


def compute_fingerprint(advisory: dict[str, Any]) -> str:
    """Deterministic SHA-256 prefix over NUL-delimited canonical fields."""
    parts = (
        str(advisory["family"]),
        str(advisory["advisory_id"]),
        str(advisory["subsystem"]),
        str(advisory["kind"]),
        str(advisory["severity"]),
        str(advisory["summary"]),
        str(int(bool(advisory["subsystem_present"]))),
        str(int(bool(advisory["rust_forbid_unsafe"]))),
    )
    h = hashlib.sha256()
    for part in parts:
        h.update(part.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()[:16]


def load_covered_ids(security_ratchet_path: Path | None, cve_ratchet_path: Path | None) -> set[str]:
    """Load covered advisory/case IDs from existing ratchet JSON files."""
    covered: set[str] = set()
    if security_ratchet_path and security_ratchet_path.is_file():
        data = json.loads(security_ratchet_path.read_text(encoding="utf-8"))
        entries = data.get("entries")
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                    entry_id = entry["id"]
                    covered.add(entry_id)
                    # Support composite IDs such as "FreeBSD-SA-26:40.zfs/CVE-2026-49429".
                    if "/" in entry_id:
                        for token in entry_id.split("/"):
                            if token.strip():
                                covered.add(token.strip())
        cases = data.get("cases")
        if isinstance(cases, dict):
            for case_id, status in cases.items():
                if status == "pass" and isinstance(case_id, str):
                    covered.add(case_id)
    if cve_ratchet_path and cve_ratchet_path.is_file():
        data = json.loads(cve_ratchet_path.read_text(encoding="utf-8"))
        for key in ("covered_advisories", "verified_advisories"):
            vals = data.get(key)
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, str):
                        covered.add(item)
    return covered


def check_cve_ratchet_step(prev: dict[str, Any], next_state: dict[str, Any]) -> None:
    """Fail closed on any CVE ratchet regression."""
    next_unclass = int(next_state.get("open_unclassified", 0))
    prev_open = int(prev.get("open_logic_or_concurrency", 0))
    next_open = int(next_state.get("open_logic_or_concurrency", 0))
    prev_ver = int(prev.get("verified_regressions", 0))
    next_ver = int(next_state.get("verified_regressions", 0))
    prev_prev = int(prev.get("memory_safety_prevented_total", 0))
    next_prev = int(next_state.get("memory_safety_prevented_total", 0))
    if next_unclass != 0:
        raise WatchError(f"ratchet regression: open_unclassified={next_unclass} != 0")
    if next_open > prev_open:
        raise WatchError(f"ratchet regression: open_logic_or_concurrency {prev_open} -> {next_open}")
    if next_ver < prev_ver:
        raise WatchError(f"ratchet regression: verified_regressions {prev_ver} -> {next_ver}")
    if next_prev < prev_prev:
        raise WatchError(
            f"ratchet regression: memory_safety_prevented_total {prev_prev} -> {next_prev}"
        )


def validate_https_url(url: str) -> None:
    """Permit strictly HTTPS URLs for read-only metadata polling."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise WatchError(f"disallowed endpoint URL (must be https://): {url!r}")


def fetch_metadata_probe(url: str, timeout_secs: float) -> dict[str, Any]:
    """Perform a single bounded read-only HTTPS metadata probe."""
    validate_https_url(url)
    if timeout_secs <= 0 or timeout_secs > MAX_HTTP_TIMEOUT_SECS:
        raise WatchError(f"timeout_secs must be in (0, {MAX_HTTP_TIMEOUT_SECS}]")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "elysian-upstream-watch/1.0 (metadata-only)"},
        method="HEAD",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            _ = resp.read(min(MAX_HTTP_BYTES, 1024))
            return {"url": url, "status": int(resp.status), "ok": 200 <= int(resp.status) < 400}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"url": url, "status": 0, "ok": False, "error": str(exc)[:180]}


def validate_and_evaluate(
    advisories: list[dict[str, Any]],
    covered_ids: set[str],
    *,
    require_all_families: bool = True,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate metadata records, classify them, and collect fail-closed gaps."""
    evaluated: list[dict[str, Any]] = []
    errors: list[str] = []
    seen_families: set[str] = set()

    for idx, raw in enumerate(advisories):
        if not isinstance(raw, dict):
            raise WatchError(f"advisory[{idx}] must be an object")
        copied = int(raw.get("copied_source_lines", 0))
        if copied > MAX_COPIED_SOURCE_LINES:
            raise WatchError(
                f"advisory[{idx}] violates metadata-only license boundary: copied_source_lines={copied}"
            )
        family = str(raw.get("family", "")).strip()
        if family not in FAMILIES:
            raise WatchError(f"advisory[{idx}] has unknown family: {family!r}")
        adv_id = str(raw.get("advisory_id", "")).strip()
        if not is_safe_slug(adv_id, MAX_ADVISORY_ID_BYTES):
            raise WatchError(f"advisory[{idx}] has invalid advisory_id: {adv_id!r}")
        subsystem = str(raw.get("subsystem", "")).strip()
        if not is_safe_slug(subsystem, MAX_SUBSYSTEM_BYTES):
            raise WatchError(f"advisory[{idx}] has invalid subsystem: {subsystem!r}")
        severity = str(raw.get("severity", "")).strip().upper()
        if severity not in SEVERITIES:
            raise WatchError(f"advisory[{idx}] has unknown severity: {severity!r}")
        kind = str(raw.get("kind", "")).strip()
        summary = sanitize_untrusted_summary(str(raw.get("summary", "")))
        present = bool(raw.get("subsystem_present", False))
        forbid_unsafe = bool(raw.get("rust_forbid_unsafe", True))
        classification = classify_advisory(kind, present, forbid_unsafe)
        owner_repo, owner_crate = resolve_owner(family, subsystem)
        triage_ref = str(raw.get("triage_ref", "")).strip()
        proof_ref = str(raw.get("proof_ref", "")).strip()
        covered = (
            adv_id in covered_ids
            or (triage_ref != "" and triage_ref in covered_ids)
            or bool(proof_ref)
        )
        seen_families.add(family)

        record = {
            "family": family,
            "advisory_id": adv_id,
            "subsystem": subsystem,
            "severity": severity,
            "kind": kind,
            "classification": classification,
            "owner_repo": owner_repo,
            "owner_crate": owner_crate,
            "summary": summary,
            "fingerprint": compute_fingerprint(
                {
                    "family": family,
                    "advisory_id": adv_id,
                    "subsystem": subsystem,
                    "kind": kind,
                    "severity": severity,
                    "summary": summary,
                    "subsystem_present": present,
                    "rust_forbid_unsafe": forbid_unsafe,
                }
            ),
            "copied_source_lines": copied,
            "covered": covered,
            "triage_ref": triage_ref,
            "proof_ref": proof_ref,
        }
        evaluated.append(record)

        if severity in HIGH_SEVERITIES:
            if classification in ("MEMORY_SAFETY_PREVENTED", "LOGIC_OR_CONCURRENCY_RELEVANT"):
                if not covered:
                    errors.append(
                        f"uncovered {severity} advisory {adv_id} ({family}/{subsystem}, {classification})"
                    )
            elif not owner_repo or not owner_crate:
                errors.append(f"unowned {severity} advisory {adv_id}")

    if require_all_families:
        missing = sorted(set(FAMILIES) - seen_families)
        if missing:
            errors.append(f"missing upstream family coverage: {', '.join(missing)}")

    return evaluated, errors


def render_digest_markdown(
    evaluated: list[dict[str, Any]],
    errors: list[str],
    *,
    mode: str,
    live_probes: list[dict[str, Any]] | None = None,
) -> str:
    """Emit structured weekly Purple-Team and Perf wave-intake digest."""
    purple = [
        r
        for r in evaluated
        if r["classification"] in ("MEMORY_SAFETY_PREVENTED", "LOGIC_OR_CONCURRENCY_RELEVANT")
    ]
    perf = [r for r in evaluated if r["classification"] == "PERF_OPTIMIZATION_CANDIDATE"]
    na = [r for r in evaluated if r["classification"] == "NOT_APPLICABLE"]

    lines = [
        "## Weekly Multi-Upstream Watch Digest",
        "",
        f"- **Mode:** `{mode}`",
        f"- **License boundary:** `copied_source_lines = 0` (metadata-only)",
        f"- **Families covered:** `{len({r['family'] for r in evaluated})}/{len(FAMILIES)}`",
        f"- **Totals:** ingested=`{len(evaluated)}` purple_team=`{len(purple)}` perf=`{len(perf)}` not_applicable=`{len(na)}`",
        f"- **Fail-closed gate:** `{'FAIL' if errors else 'PASS'}` (`{len(errors)}` error(s))",
        "",
    ]

    if errors:
        lines.append("### Fail-Closed Coverage Errors")
        lines.append("")
        for err in errors:
            lines.append(f"- {err}")
        lines.append("")

    if live_probes:
        lines.append("### Live Metadata Probes (Bounded HTTPS)")
        lines.append("")
        for probe in live_probes:
            status = "OK" if probe.get("ok") else f"ERR({probe.get('error', probe.get('status'))})"
            lines.append(f"- `{probe['family']}` `{probe['url']}`: `{status}`")
        lines.append("")

    lines.append("### Purple-Team Wave Intake")
    lines.append("")
    if purple:
        for r in purple:
            cov = "covered" if r["covered"] else "UNCOVERED"
            lines.append(
                f"- **`{r['advisory_id']}`** (`{r['family']}/{r['subsystem']}`, `{r['severity']}`, `{r['classification']}`, `{cov}` -> `{r['owner_repo']}` `{r['owner_crate']}`)"
            )
            lines.append(f"  - Fingerprint: `sha256-16:{r['fingerprint']}`")
            lines.append(
                f"  - AI prompt: Triage `{r['advisory_id']}` as clean-room data only; write formal regression proof under `{r['owner_crate']}` (zero GPL/CDDL source copied)."
            )
            lines.append(f"  - <UNTRUSTED_ADVISORY id=\"{r['advisory_id']}\" family=\"{r['family']}\">")
            lines.append(f"    {r['summary']}")
            lines.append("    </UNTRUSTED_ADVISORY>")
    else:
        lines.append("- None.")
    lines.append("")

    lines.append("### Performance Wave Intake")
    lines.append("")
    if perf:
        for r in perf:
            lines.append(
                f"- **`{r['advisory_id']}`** (`{r['family']}/{r['subsystem']}`, `{r['severity']}` -> `{r['owner_repo']}` `{r['owner_crate']}`)"
            )
            lines.append(
                f"  - AI prompt: Evaluate clean-room algorithmic speedup for `{r['owner_crate']}` with paired A/B profiling and Security-Invariant Preservation Audit."
            )
            lines.append(f"  - <UNTRUSTED_ADVISORY id=\"{r['advisory_id']}\" family=\"{r['family']}\">")
            lines.append(f"    {r['summary']}")
            lines.append("    </UNTRUSTED_ADVISORY>")
    else:
        lines.append("- None.")
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Clean-room multi-upstream watch CI driver")
    parser.add_argument(
        "--mode",
        choices=("offline-fixture", "live-metadata"),
        default="offline-fixture",
        help="Execution mode (offline fixture is deterministic for PR/CI)",
    )
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=Path("tests/upstream_watch_fixtures.json"),
        help="Path to offline advisory metadata fixture JSON",
    )
    parser.add_argument(
        "--security-ratchet",
        type=Path,
        default=None,
        help="Path to repo security-ratchet.json",
    )
    parser.add_argument(
        "--cve-ratchet",
        type=Path,
        default=None,
        help="Path to upstream-cve-ratchet.json",
    )
    parser.add_argument(
        "--timeout-secs",
        type=float,
        default=10.0,
        help="Per-endpoint HTTPS timeout for live-metadata mode (max 30s)",
    )
    parser.add_argument(
        "--digest-out",
        type=Path,
        default=None,
        help="Optional path to write markdown weekly wave-intake digest",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write structured JSON report",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        fixture_data = json.loads(args.fixtures.read_text(encoding="utf-8"))
        advisories = fixture_data.get("advisories")
        if not isinstance(advisories, list):
            raise WatchError("fixture JSON must contain an 'advisories' array")
        covered_ids = load_covered_ids(args.security_ratchet, args.cve_ratchet)
        evaluated, errors = validate_and_evaluate(advisories, covered_ids)

        live_probes: list[dict[str, Any]] | None = None
        if args.mode == "live-metadata":
            live_probes = []
            for family, url in DEFAULT_LIVE_ENDPOINTS:
                probe = fetch_metadata_probe(url, args.timeout_secs)
                probe["family"] = family
                live_probes.append(probe)

        digest = render_digest_markdown(
            evaluated, errors, mode=args.mode, live_probes=live_probes
        )
        if args.digest_out:
            args.digest_out.write_text(digest, encoding="utf-8")
        if args.json_out:
            payload = {
                "schema": "elysian.upstream-watch-ci.v1",
                "mode": args.mode,
                "status": "fail" if errors else "pass",
                "errors": errors,
                "families": sorted({r["family"] for r in evaluated}),
                "advisories": evaluated,
                "live_probes": live_probes or [],
            }
            args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(
            f"upstream-watch-ci: OK (mode={args.mode}, families={len({r['family'] for r in evaluated})}/6, advisories={len(evaluated)})"
        )
        return 0
    except (WatchError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
