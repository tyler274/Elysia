#!/usr/bin/env bash
# Check for residual `moss` / `libkernel-` references after the M10 Elysia rename.
#
# Allowlists:
#   - git remote URLs (`github.com/tyler274/moss-kernel`)
#   - historical `CHANGELOG.md` files
#   - M10 rename plan & tooling (`docs/M10_ELYSIA_RENAME_PLAN.md`,
#     `scripts/rename-to-elysia.py`, `scripts/check-no-moss-refs.sh`)
#   - lines explicitly tagged `legacy-moss-alias`
#
# Usage:
#   scripts/check-no-moss-refs.sh               # strict mode (exits 1 if residual hits remain)
#   scripts/check-no-moss-refs.sh --report-only # prints summary counts and exits 0
#   scripts/check-no-moss-refs.sh --max-hits N  # monotonic ratchet (exits 1 if hits > N)
set -euo pipefail

REPORT_ONLY=0
MAX_HITS=""
if [ "$#" -eq 0 ]; then
    :
elif [ "${1}" = "--report-only" ] && [ "$#" -eq 1 ]; then
    REPORT_ONLY=1
elif [ "${1}" = "--max-hits" ] && [ "$#" -eq 2 ] && [[ "${2}" =~ ^[0-9]+$ ]]; then
    MAX_HITS="${2}"
else
    echo "usage: $0 [--report-only | --max-hits N]" >&2
    exit 2
fi

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "${REPO_ROOT}"

TMP_HITS="$(mktemp "${TMPDIR:-/tmp}/elysia-moss-refs.XXXXXX")"
trap 'rm -f "${TMP_HITS}"' EXIT

# Search tracked files only, excluding allowlisted files and patterns.
git grep -n -I -E '\b(moss|Moss|MOSS)\b|libkernel-[a-z0-9-]+' -- \
    ':!CHANGELOG.md' \
    ':!*/CHANGELOG.md' \
    ':!docs/M10_ELYSIA_RENAME_PLAN.md' \
    ':!scripts/rename-to-elysia.py' \
    ':!scripts/check-no-moss-refs.sh' \
    ':!Cargo.lock' \
    | grep -v -E 'github\.com[:/]tyler274/moss-kernel|legacy-moss-alias' \
    > "${TMP_HITS}" || true

TOTAL="$(wc -l < "${TMP_HITS}" | tr -d '[:space:]')"
if [ "${TOTAL}" -eq 0 ]; then
    echo "check-no-moss-refs: PASS (0 residual references)"
    exit 0
fi

echo "check-no-moss-refs: ${TOTAL} residual line(s) across tracked files:"
awk -F: '{
    split($1, p, "/");
    bucket = (length(p) > 1) ? p[1] "/" p[2] : p[1];
    counts[bucket]++;
} END {
    for (b in counts) printf "  %6d  %s\n", counts[b], b;
}' "${TMP_HITS}" | sort -rn | head -n 20

if [ "${REPORT_ONLY}" -eq 1 ]; then
    echo "check-no-moss-refs: REPORT-ONLY exit 0"
    exit 0
fi

if [ -n "${MAX_HITS}" ]; then
    if [ "${TOTAL}" -le "${MAX_HITS}" ]; then
        echo "check-no-moss-refs: PASS (${TOTAL} <= ${MAX_HITS} monotonic ratchet; preserving elysia and zfs package aliases)"
        exit 0
    fi
    echo "check-no-moss-refs: FAIL (${TOTAL} > ${MAX_HITS} monotonic ratchet regression!)" >&2
    exit 1
fi

echo "check-no-moss-refs: FAIL (run with --report-only during M10 migration)" >&2
exit 1
