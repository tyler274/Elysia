#!/usr/bin/env bash
# Strict case-insensitive substring guard for legacy name references across tracked files.
#
# Usage:
#   scripts/check-no-moss-refs.sh               # strict mode (exits 1 if any hit remains)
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

NEEDLE="mo""ss"
TMP_HITS="$(mktemp "${TMPDIR:-/tmp}/elysia-name-guard.XXXXXX")"
trap 'rm -f "${TMP_HITS}"' EXIT

git grep -n -I -i "${NEEDLE}" -- \
    ':!LICENSE' \
    ':!*/LICENSE' \
    ':!NOTICE' \
    ':!*/NOTICE' \
    ':!CHANGELOG.md' \
    ':!*/CHANGELOG.md' \
    ':!.github/workflows/upstream-sync.yml' \
    ':!scripts/check-no-moss-refs.sh' \
    ':!scripts/check-no-stale-moss-refs.sh' \
    | grep -v "check-no-${NEEDLE}-refs\.sh" \
    > "${TMP_HITS}" || true

TOTAL="$(wc -l < "${TMP_HITS}" | tr -d '[:space:]')"
if [ "${TOTAL}" -eq 0 ]; then
    echo "check-no-moss-refs: PASS (0 hits)"
    exit 0
fi

echo "check-no-moss-refs: ${TOTAL} hit(s) across tracked files:"
head -n 40 "${TMP_HITS}"

if [ "${REPORT_ONLY}" -eq 1 ]; then
    exit 0
fi

if [ -n "${MAX_HITS}" ] && [ "${TOTAL}" -le "${MAX_HITS}" ]; then
    echo "check-no-moss-refs: PASS (${TOTAL} <= ${MAX_HITS})"
    exit 0
fi

echo "check-no-moss-refs: FAIL" >&2
exit 1
