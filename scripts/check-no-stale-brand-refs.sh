#!/usr/bin/env bash
# Shared stale-brand guard matching legacy project names across tracked files.
#
# Usage:
#   scripts/check-no-stale-brand-refs.sh            # strict check (default)
#   scripts/check-no-stale-brand-refs.sh --self-test # offline unit tests
set -euo pipefail

MAX_ALLOWLIST_ENTRIES=3
PATTERN='\bmoss\b|\bcurie\b|\bsprout\b|CURIE_|SPROUT_|MOSS_'

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ALLOWLIST="${ROOT_DIR}/scripts/stale-brand-allowlist.txt"

run_scan() {
  local repo_root="$1"
  local allow_file="$2"
  local max_entries="$3"
  local guard_script="${BASH_SOURCE[0]}"
  python3 - "$repo_root" "$allow_file" "$max_entries" "$PATTERN" "$guard_script" <<'PY'
import pathlib, re, subprocess, sys

repo = pathlib.Path(sys.argv[1])
allow_path = pathlib.Path(sys.argv[2])
max_entries = int(sys.argv[3])
pat = re.compile(sys.argv[4], re.I)
self_files = {
    pathlib.Path(sys.argv[5]).resolve(),
    allow_path.resolve(),
}
allowed_reasons = (
    "upstream attribution",
    "deprecated compat alias",
    "historical changelog entry",
    "historical rename-plan doc",
)

allow_rules = []
for raw in allow_path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if "#" not in line:
        print(f"allowlist error: missing '# <reason>' in: {line}", file=sys.stderr)
        sys.exit(1)
    spec, reason = [x.strip() for x in line.split("#", 1)]
    if not any(r in reason.lower() for r in allowed_reasons):
        print(f"allowlist error: disallowed reason '{reason}' for '{spec}'", file=sys.stderr)
        sys.exit(1)
    if ":" in spec:
        path_pat, line_rx = spec.split(":", 1)
        allow_rules.append((path_pat, re.compile(line_rx)))
    else:
        allow_rules.append((spec, None))

if len(allow_rules) > max_entries:
    print(
        f"allowlist error: {len(allow_rules)} entries exceed MAX_ALLOWLIST_ENTRIES={max_entries}",
        file=sys.stderr,
    )
    sys.exit(1)

tracked = subprocess.check_output(
    ["git", "-C", str(repo), "ls-files", "-z"], text=False
).split(b"\0")

bad = []
for raw_p in tracked:
    if not raw_p:
        continue
    rel = raw_p.decode("utf-8", errors="surrogateescape")
    fp = repo / rel
    if not fp.is_file() or fp.resolve() in self_files:
        continue
    try:
        content = fp.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    for lineno, line in enumerate(content.splitlines(), 1):
        if not pat.search(line):
            continue
        ok = False
        for p_match, l_rx in allow_rules:
            if rel == p_match and (l_rx is None or l_rx.search(line)):
                ok = True
                break
        if not ok:
            bad.append(f"{rel}:{lineno}: {line.strip()[:140]}")

if bad:
    for item in bad[:50]:
        print(item, file=sys.stderr)
    print(f"check-no-stale-brand-refs: FAIL ({len(bad)} unallowlisted hit(s))", file=sys.stderr)
    sys.exit(1)
print(f"check-no-stale-brand-refs: PASS (0 unallowlisted hits, allowlist={len(allow_rules)}/{max_entries})")
PY
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  git -C "$tmp" init -q
  echo "clean file" > "$tmp/ok.txt"
  git -C "$tmp" add ok.txt
  echo "# empty" > "$tmp/allow.txt"
  run_scan "$tmp" "$tmp/allow.txt" 0 >/dev/null
  echo "legacy CURIE_FC_EXIT=0" > "$tmp/bad.txt"
  git -C "$tmp" add bad.txt
  if run_scan "$tmp" "$tmp/allow.txt" 0 >/dev/null 2>&1; then
    echo "self-test FAIL: expected bad.txt to fail" >&2
    exit 1
  fi
  echo "bad.txt # upstream attribution" > "$tmp/allow.txt"
  run_scan "$tmp" "$tmp/allow.txt" 1 >/dev/null
  if run_scan "$tmp" "$tmp/allow.txt" 0 >/dev/null 2>&1; then
    echo "self-test FAIL: expected ceiling overflow to fail" >&2
    exit 1
  fi
  echo "check-no-stale-brand-refs --self-test: PASS"
  exit 0
fi

run_scan "${ROOT_DIR}" "${ALLOWLIST}" "${MAX_ALLOWLIST_ENTRIES}"
