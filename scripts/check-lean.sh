#!/usr/bin/env bash
# Checks Lean 4 certificate files under formal/lean/ for:
#   1. Zero `sorry`, `admit`, `axiom`, `unsafe`, `implemented_by`, or `extern`
#      outside comments (`-- ...` and nested `/- ... -/`).
#   2. Full Lean 4 type-checking when `lean` (or $LEAN) is installed.
#
# Usage:
#   scripts/check-lean.sh [--require-lean] [file.lean ...]
#   scripts/check-lean.sh --self-test
#
# Without --require-lean, missing `lean` exits 0 after passing the static
# scanner and prints an explicit notice that Lean compilation was skipped.
# With --require-lean (used by Tier 2 CI), missing `lean` exits non-zero.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

strip_lean_comments() {
    awk '
    {
        line = $0
        n = length(line)
        i = 1
        out = ""
        while (i <= n) {
            c2 = (i < n) ? substr(line, i, 2) : ""
            if (depth > 0) {
                if (c2 == "/-") {
                    depth++
                    i += 2
                } else if (c2 == "-/") {
                    depth--
                    i += 2
                } else {
                    i++
                }
            } else {
                if (c2 == "--") {
                    break
                } else if (c2 == "/-") {
                    depth++
                    i += 2
                } else {
                    out = out substr(line, i, 1)
                    i++
                }
            }
        }
        print out
    }
    ' "$1"
}

scan_file() {
    local file="$1"
    local stripped hits
    if [[ ! -r "${file}" ]]; then
        echo "error: cannot read ${file}" >&2
        return 1
    fi
    stripped="$(mktemp)"
    strip_lean_comments "${file}" >"${stripped}"
    hits="$(grep -En '(^|[^[:alnum:]_])(sorry|admit|axiom|unsafe|implemented_by|extern)([^[:alnum:]_]|$)' "${stripped}" || true)"
    rm -f "${stripped}"
    if [[ -n "${hits}" ]]; then
        echo "error: forbidden Lean proof escape found in ${file}:" >&2
        echo "${hits}" >&2
        return 1
    fi
    return 0
}

run_self_test() {
    local tmpdir
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "${tmpdir}"' RETURN

    cat >"${tmpdir}/ok.lean" <<'EOF'
/- Block comment mentioning sorry and axiom; /- nested admit -/ still comment -/
-- Line comment mentioning sorry, axiom, unsafe, implemented_by, extern.
def ok : Nat := 1
theorem ok_eq : ok = 1 := rfl
EOF
    scan_file "${tmpdir}/ok.lean"

    for tok in sorry admit "axiom bad : True" "unsafe def f := 0" "@[implemented_by g]" "@[extern \"c\"]"; do
        cat >"${tmpdir}/bad.lean" <<EOF
def x := 0
${tok}
EOF
        if scan_file "${tmpdir}/bad.lean" >/dev/null 2>&1; then
            echo "error: self-test failed to reject '${tok}'" >&2
            return 1
        fi
    done

    scan_file "${REPO_ROOT}/formal/lean/AtgCyreneCertificate.lean"
    echo "check-lean self-test: PASSED"
}

require_lean=0
files=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --self-test)
            run_self_test
            exit 0
            ;;
        --require-lean)
            require_lean=1
            shift
            ;;
        -h|--help)
            sed -n '2,12p' "$0"
            exit 0
            ;;
        *)
            files+=("$1")
            shift
            ;;
    esac
done

if [[ ${#files[@]} -eq 0 ]]; then
    shopt -s nullglob
    files=("${REPO_ROOT}/formal/lean"/*.lean)
fi

if [[ ${#files[@]} -eq 0 ]]; then
    echo "error: no .lean files found" >&2
    exit 1
fi

for f in "${files[@]}"; do
    scan_file "${f}"
    echo "static scan OK: ${f}"
done

LEAN_BIN="${LEAN:-$(command -v lean || true)}"
if [[ -z "${LEAN_BIN}" ]] || [[ ! -x "${LEAN_BIN}" ]]; then
    if [[ "${require_lean}" -eq 1 ]]; then
        echo "error: lean compiler not found in PATH (--require-lean set)" >&2
        exit 1
    fi
    echo "NOTE: lean4 not installed; static zero-sorry/zero-axiom scan PASSED (lean compilation skipped)."
    exit 0
fi

echo "Using Lean: $("${LEAN_BIN}" --version)"
for f in "${files[@]}"; do
    out="$(mktemp)"
    if ! "${LEAN_BIN}" "${f}" >"${out}" 2>&1; then
        cat "${out}" >&2
        rm -f "${out}"
        echo "error: lean check failed for ${f}" >&2
        exit 1
    fi
    if grep -Eq 'sorryAx|declaration uses .sorry.' "${out}"; then
        cat "${out}" >&2
        rm -f "${out}"
        echo "error: lean output reported sorry usage for ${f}" >&2
        exit 1
    fi
    cat "${out}"
    rm -f "${out}"
    echo "lean check OK: ${f}"
done
