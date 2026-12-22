#!/usr/bin/env bash
# CI guard for stale `Moss` / `moss-kernel` references across tracked files.
#
# Allowlists:
#   - explicit upstream origin attribution (`hexagonal-sun/moss-kernel`,
#     `tyler274/moss-kernel` historical remote URLs)
#   - `LICENSE`, `NOTICE`, and historical `CHANGELOG.md` files
#   - `.github/workflows/upstream-sync.yml`
#   - historical migration docs & tooling (`docs/M10_ELYSIA_RENAME_PLAN.md`,
#     `scripts/rename-to-elysia.py`, `scripts/test_rename_to_elysia.py`,
#     `scripts/check-no-moss-refs.sh`, `scripts/check-no-stale-moss-refs.sh`)
#   - transitional `moss` kernel binary paths and `legacy-moss-alias` markers
#
# Usage:
#   scripts/check-no-stale-moss-refs.sh               # strict mode (exits 1 if stale hits remain)
#   scripts/check-no-stale-moss-refs.sh --report-only # prints summary counts and exits 0
#   scripts/check-no-stale-moss-refs.sh --max-hits N  # monotonic ratchet (exits 1 if hits > N)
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

TMP_HITS="$(mktemp "${TMPDIR:-/tmp}/elysia-stale-moss-refs.XXXXXX")"
trap 'rm -f "${TMP_HITS}"' EXIT

# Search tracked text files, excluding allowlisted origin/license/migration files
# and explicit attribution / transitional binary patterns.
git grep -n -I -E '\b(moss|Moss|MOSS)\b|moss-kernel' -- \
    ':!LICENSE' \
    ':!*/LICENSE' \
    ':!NOTICE' \
    ':!*/NOTICE' \
    ':!CHANGELOG.md' \
    ':!*/CHANGELOG.md' \
    ':!.github/workflows/upstream-sync.yml' \
    ':!docs/M10_ELYSIA_RENAME_PLAN.md' \
    ':!scripts/rename-to-elysia.py' \
    ':!scripts/test_rename_to_elysia.py' \
    ':!scripts/check-no-moss-refs.sh' \
    ':!scripts/check-no-stale-moss-refs.sh' \
    ':!Cargo.lock' \
    ':!*/Cargo.lock' \
    | grep -v -E 'hexagonal-sun/moss-kernel|github\.com[:/]tyler274/moss-kernel|legacy-moss-alias|target/[a-zA-Z0-9_./-]+/moss([^a-zA-Z0-9_/-]|$)' \
    > "${TMP_HITS}" || true

TOTAL="$(wc -l < "${TMP_HITS}" | tr -d '[:space:]')"
if [ "${TOTAL}" -eq 0 ]; then
    echo "check-no-stale-moss-refs: PASS (0 stale references)"
    exit 0
fi

echo "check-no-stale-moss-refs: ${TOTAL} stale line(s) across tracked files:"
awk -F: '{
    split($1, p, "/");
    bucket = (length(p) > 1) ? p[1] "/" p[2] : p[1];
    counts[bucket]++;
} END {
    for (b in counts) printf "  %6d  %s\n", counts[b], b;
}' "${TMP_HITS}" | sort -rn | head -n 20

if [ "${REPORT_ONLY}" -eq 1 ]; then
    echo "check-no-stale-moss-refs: REPORT-ONLY exit 0"
    exit 0
fi

if [ -n "${MAX_HITS}" ]; then
    if [ "${TOTAL}" -le "${MAX_HITS}" ]; then
        echo "check-no-stale-moss-refs: PASS (${TOTAL} <= ${MAX_HITS} monotonic ratchet)"
        exit 0
    fi
    echo "check-no-stale-moss-refs: FAIL (${TOTAL} > ${MAX_HITS} monotonic ratchet regression)" >&2
    exit 1
fi

echo "check-no-stale-moss-refs: FAIL (use --report-only during migration)" >&2
exit 1
