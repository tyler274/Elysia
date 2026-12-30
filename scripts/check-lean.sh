#!/usr/bin/env bash
# Checks Lean 4 certificate files under formal/lean/ for:
#   1. Zero `sorry`, `admit`, `axiom`, `unsafe`, `implemented_by`, or `extern`
#      outside comments (`-- ...` and nested `/- ... -/`).
#   2. Full Lean 4 type-checking when `lean` (or $LEAN) is installed.
#   3. Strict `#print axioms` verification allowing only standard core axioms:
#      `propext`, `Classical.choice`, `Quot.sound`.
#   4. Optional (`--check-links`) automated verification of Verus/Rust refinement
#      cross-references in `formal/lean/README.md`.
#   5. Optional (`--json`) deterministic JSON report emission.
#
# Usage:
#   scripts/check-lean.sh [--require-lean] [--check-links] [--export-ndjson DIR] [--json] [file.lean ...]
#   scripts/check-lean.sh --self-test
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

ALLOWED_AXIOMS_REGEX='^(propext|Classical\.choice|Quot\.sound)$'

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

extract_theorems() {
    local file="$1"
    local stripped
    stripped="$(mktemp)"
    strip_lean_comments "${file}" >"${stripped}"
    awk '
    /^[[:space:]]*namespace[[:space:]]+[A-Za-z0-9_.]+/ {
        ns = $2
        depth++
        ns_stack[depth] = ns
        next
    }
    /^[[:space:]]*end[[:space:]]+[A-Za-z0-9_.]+/ {
        if (depth > 0) depth--
        next
    }
    /^[[:space:]]*theorem[[:space:]]+[A-Za-z0-9_]+/ {
        thm = $2
        sub(/[:(].*$/, "", thm)
        full = ""
        for (k = 1; k <= depth; k++) {
            full = (full == "" ? ns_stack[k] : full "." ns_stack[k])
        }
        print (full == "" ? thm : full "." thm)
    }
    ' "${stripped}"
    rm -f "${stripped}"
}

check_axioms() {
    local lean_bin="$1"
    local file="$2"
    local probe out bad_axioms thm count=0
    local -a theorems=()
    mapfile -t theorems < <(extract_theorems "${file}")
    if [[ ${#theorems[@]} -eq 0 ]]; then
        echo "error: no theorems found in ${file}" >&2
        return 1
    fi

    probe="$(mktemp --suffix=.lean)"
    out="$(mktemp)"
    cp "${file}" "${probe}"
    printf '\n' >>"${probe}"
    for thm in "${theorems[@]}"; do
        printf '#print axioms %s\n' "${thm}" >>"${probe}"
        count=$((count + 1))
    done

    if ! "${lean_bin}" "${probe}" >"${out}" 2>&1; then
        cat "${out}" >&2
        rm -f "${probe}" "${out}"
        echo "error: lean #print axioms pass failed for ${file}" >&2
        return 1
    fi

    if grep -Eq 'sorryAx|declaration uses .sorry.' "${out}"; then
        cat "${out}" >&2
        rm -f "${probe}" "${out}"
        echo "error: lean output reported sorry usage for ${file}" >&2
        return 1
    fi

    # Parse lines of the form: "'Foo.bar' depends on axioms: [propext, Quot.sound]"
    bad_axioms="$(awk '
        /depends on axioms: \[/ {
            s = $0
            sub(/^.*\[/, "", s)
            sub(/\].*$/, "", s)
            n = split(s, arr, ",")
            for (i = 1; i <= n; i++) {
                ax = arr[i]
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", ax)
                if (ax != "" && ax !~ /^(propext|Classical\.choice|Quot\.sound)$/) {
                    print ax
                }
            }
        }
    ' "${out}" | sort -u)"

    rm -f "${probe}" "${out}"
    if [[ -n "${bad_axioms}" ]]; then
        echo "error: disallowed Lean axioms detected in ${file}: ${bad_axioms}" >&2
        return 1
    fi
    echo "${count}"
    return 0
}

check_refinement_links() {
    local readme="$1"
    local root="$2"
    if [[ ! -r "${readme}" ]]; then
        echo "error: cannot read ${readme}" >&2
        return 1
    fi
    python3 -W error -B - "${readme}" "${root}" <<'PY'
import pathlib, re, sys

readme = pathlib.Path(sys.argv[1])
root = pathlib.Path(sys.argv[2])
checked = 0
for lineno, line in enumerate(readme.read_text(encoding="utf-8").splitlines(), 1):
    if not line.startswith(("| `formal/lean/", "| `crates/")):
        continue
    cols = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(cols) != 4:
        print(f"error: {readme}:{lineno}: expected 4 columns in refinement table", file=sys.stderr)
        sys.exit(1)
    lean_rel, lean_thm, rs_rel, rs_sym = [c.strip("`") for c in cols]
    lean_path = root / lean_rel
    rs_path = root / rs_rel
    if not lean_path.is_file():
        print(f"error: {readme}:{lineno}: missing Lean file {lean_rel}", file=sys.stderr)
        sys.exit(1)
    if not rs_path.is_file():
        print(f"error: {readme}:{lineno}: missing Verus/Rust file {rs_rel}", file=sys.stderr)
        sys.exit(1)
    lean_text = lean_path.read_text(encoding="utf-8")
    if not re.search(rf"^\s*theorem\s+{re.escape(lean_thm)}\b", lean_text, re.MULTILINE):
        print(f"error: {readme}:{lineno}: theorem '{lean_thm}' not found in {lean_rel}", file=sys.stderr)
        sys.exit(1)
    rs_text = rs_path.read_text(encoding="utf-8")
    if not re.search(rf"\b(?:fn|struct|enum|const)\s+{re.escape(rs_sym)}\b", rs_text):
        print(f"error: {readme}:{lineno}: symbol '{rs_sym}' not found in {rs_rel}", file=sys.stderr)
        sys.exit(1)
    checked += 1

if checked == 0:
    print(f"error: no refinement links found in {readme}", file=sys.stderr)
    sys.exit(1)
print(checked)
PY
}

export_ndjson_file() {
    local lean_bin="$1"
    local leanexport_bin="$2"
    local file="$3"
    local out_dir="$4"
    local mod_name olean_dir olean_path lean_libdir out_ndjson err_out
    local -a theorems=()

    mapfile -t theorems < <(extract_theorems "${file}")
    if [[ ${#theorems[@]} -eq 0 ]]; then
        echo "error: no theorems found to export in ${file}" >&2
        return 1
    fi

    mkdir -p "${out_dir}"
    mod_name="$(basename "${file}" .lean)"
    olean_dir="$(mktemp -d)"
    olean_path="${olean_dir}/${mod_name}.olean"
    out_ndjson="${out_dir}/${mod_name}.ndjson"
    err_out="$(mktemp)"

    if ! "${lean_bin}" --root="$(dirname "${file}")" -o "${olean_path}" "${file}" >"${err_out}" 2>&1; then
        cat "${err_out}" >&2
        rm -rf "${olean_dir}" "${err_out}"
        echo "error: lean -o failed for ${file}" >&2
        return 1
    fi

    lean_libdir="$("${lean_bin}" --print-libdir)"
    # Never pass --version to leanexport (it ignores the flag and dumps stdin/empty env).
    if ! PATH="$(dirname "${lean_bin}"):${PATH}" LEAN_PATH="${olean_dir}:${lean_libdir}" \
        "${leanexport_bin}" "${mod_name}" -- "${theorems[@]}" >"${out_ndjson}" 2>"${err_out}"; then
        cat "${err_out}" >&2
        rm -rf "${olean_dir}" "${err_out}"
        echo "error: leanexport failed for ${file}" >&2
        return 1
    fi

    rm -rf "${olean_dir}" "${err_out}"

    if ! head -n 1 "${out_ndjson}" | grep -q '"format":{"version":"3.1.0"}'; then
        echo "error: exported NDJSON missing format version 3.1.0 header in ${out_ndjson}" >&2
        return 1
    fi
    if ! grep -q '"thm":' "${out_ndjson}"; then
        echo "error: exported NDJSON contains no theorem records in ${out_ndjson}" >&2
        return 1
    fi

    echo "${#theorems[@]}"
    return 0
}

emit_json() {
    local lean_ver="$1"
    local files_csv="$2"
    local theorem_total="$3"
    local links_checked="$4"
    local compiled="$5"
    local export_status="${6:-skipped}"
    local exported_theorems="${7:-0}"
    local exported_csv="${8:-}"
    python3 -W error -B - "${lean_ver}" "${files_csv}" "${theorem_total}" "${links_checked}" "${compiled}" "${export_status}" "${exported_theorems}" "${exported_csv}" <<'PY'
import json, sys
ver, files_csv, thms, links, compiled, export_status, exported_thms, exported_csv = sys.argv[1:]
files = [f for f in files_csv.split(",") if f]
exported = [f for f in exported_csv.split(",") if f]
payload = {
    "schema": "elysia-lean-check/v1",
    "lean_version": ver,
    "compiled": compiled == "1",
    "files": sorted(files),
    "theorems_checked": int(thms),
    "links_checked": int(links),
    "export_status": export_status,
    "exported_theorems": int(exported_thms),
    "exported_files": sorted(exported),
    "allowed_axioms": ["Classical.choice", "Quot.sound", "propext"],
    "all_ok": True,
}
print(json.dumps(payload, sort_keys=True))
PY
}

run_self_test() {
    local tmpdir lean_bin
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

    # Negative test: missing refinement link must fail closed.
    cat >"${tmpdir}/bad_readme.md" <<'EOF'
| `formal/lean/AtgCyreneCertificate.lean` | `does_not_exist` | `formal/verus/atg_geometry_invariants.rs` | `missing_sym` |
EOF
    if check_refinement_links "${tmpdir}/bad_readme.md" "${REPO_ROOT}" >/dev/null 2>&1; then
        echo "error: self-test failed to reject broken refinement link" >&2
        return 1
    fi

    lean_bin="${LEAN:-$(command -v lean || true)}"
    if [[ -n "${lean_bin}" ]] && [[ -x "${lean_bin}" ]]; then
        # Negative test: Lean `#print axioms` must reject custom axiom declarations.
        cat >"${tmpdir}/bad_ax.lean" <<'EOF'
axiom customAx : True
theorem uses_custom : True := customAx
EOF
        if check_axioms "${lean_bin}" "${tmpdir}/bad_ax.lean" >/dev/null 2>&1; then
            echo "error: self-test failed to reject custom axiom" >&2
            return 1
        fi
        # Negative test: Lean must reject sorryAx in proof term.
        cat >"${tmpdir}/bad_sorry.lean" <<'EOF'
theorem uses_sorry : 1 = 2 := by sorry
EOF
        if check_axioms "${lean_bin}" "${tmpdir}/bad_sorry.lean" >/dev/null 2>&1; then
            echo "error: self-test failed to reject sorry theorem" >&2
            return 1
        fi
    fi

    local lean_scan_files=()
    mapfile -t lean_scan_files < <(
        {
            if [[ -d "${REPO_ROOT}/formal/lean" ]]; then
                find "${REPO_ROOT}/formal/lean" -maxdepth 1 -type f -name '*.lean' -print
            fi
            if [[ -d "${REPO_ROOT}/crates" ]]; then
                find "${REPO_ROOT}/crates" \( -name target -o -name '.?*' \) -prune -o \
                    -type f \( -path '*/formal/lean/*.lean' -o -path '*/proofs/lean/*.lean' -o -path '*/proofs/lean/*/*.lean' \) -print
            fi
        } | LC_ALL=C sort -u
    )
    for f in "${lean_scan_files[@]}"; do
        scan_file "${f}"
    done
    check_refinement_links "${REPO_ROOT}/formal/lean/README.md" "${REPO_ROOT}" >/dev/null

    # Graceful unavailable behavior when leanexport is absent (e.g. lean4-4.28.0).
    local unavail_json
    unavail_json="$(LEANEXPORT=/nonexistent/leanexport "${BASH_SOURCE[0]}" --export-ndjson "${tmpdir}/ndjson_unavail" --json "${tmpdir}/ok.lean")"
    if ! grep -q '"export_status": "unavailable"' <<<"${unavail_json}"; then
        echo "error: self-test failed to report unavailable leanexport status: ${unavail_json}" >&2
        return 1
    fi

    # Positive export test when lean + leanexport are installed (lean4 >= 4.35.0).
    local leanexport_bin
    leanexport_bin="${LEANEXPORT:-$(command -v leanexport || true)}"
    if [[ -n "${lean_bin}" ]] && [[ -x "${lean_bin}" ]] && [[ -n "${leanexport_bin}" ]] && [[ -x "${leanexport_bin}" ]]; then
        cat >"${tmpdir}/ExportSmoke.lean" <<'EOF'
theorem export_smoke_eq : 1 + 1 = 2 := rfl
EOF
        local exp_count
        exp_count="$(export_ndjson_file "${lean_bin}" "${leanexport_bin}" "${tmpdir}/ExportSmoke.lean" "${tmpdir}/ndjson_ok")"
        if [[ "${exp_count}" != "1" ]] || [[ ! -s "${tmpdir}/ndjson_ok/ExportSmoke.ndjson" ]]; then
            echo "error: self-test leanexport smoke produced unexpected output" >&2
            return 1
        fi
    fi
    echo "check-lean self-test: PASSED"
}

require_lean=0
check_links=0
json_out=0
export_ndjson_dir=""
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
        --check-links)
            check_links=1
            shift
            ;;
        --export-ndjson)
            if [[ $# -lt 2 ]]; then
                echo "error: --export-ndjson requires an output directory argument" >&2
                exit 1
            fi
            export_ndjson_dir="$2"
            shift 2
            ;;
        --json)
            json_out=1
            shift
            ;;
        -h|--help)
            sed -n '2,15p' "$0"
            exit 0
            ;;
        *)
            files+=("$1")
            shift
            ;;
    esac
done

if [[ ${#files[@]} -eq 0 ]]; then
    mapfile -t files < <(
        {
            if [[ -d "${REPO_ROOT}/formal/lean" ]]; then
                find "${REPO_ROOT}/formal/lean" -maxdepth 1 -type f -name '*.lean' -print
            fi
            if [[ -d "${REPO_ROOT}/crates" ]]; then
                find "${REPO_ROOT}/crates" \( -name target -o -name '.?*' \) -prune -o \
                    -type f \( -path '*/formal/lean/*.lean' -o -path '*/proofs/lean/*.lean' -o -path '*/proofs/lean/*/*.lean' \) -print
            fi
        } | LC_ALL=C sort -u
    )
    check_links=1
fi

if [[ ${#files[@]} -eq 0 ]]; then
    echo "error: no .lean files found" >&2
    exit 1
fi

links_checked=0
if [[ "${check_links}" -eq 1 ]]; then
    links_checked="$(check_refinement_links "${REPO_ROOT}/formal/lean/README.md" "${REPO_ROOT}")"
    if [[ "${json_out}" -eq 0 ]]; then
        echo "refinement links OK: ${links_checked}"
    fi
fi

rel_files=()
for f in "${files[@]}"; do
    scan_file "${f}"
    if [[ "${json_out}" -eq 0 ]]; then
        echo "static scan OK: ${f}"
    fi
    rel="${f#"${REPO_ROOT}/"}"
    rel_files+=("${rel}")
done

files_csv="$(IFS=,; echo "${rel_files[*]}")"
LEAN_BIN="${LEAN:-$(command -v lean || true)}"
if [[ -z "${LEAN_BIN}" ]] || [[ ! -x "${LEAN_BIN}" ]]; then
    if [[ "${require_lean}" -eq 1 ]]; then
        echo "error: lean compiler not found in PATH (--require-lean set)" >&2
        exit 1
    fi
    if [[ "${json_out}" -eq 1 ]]; then
        emit_json "not-installed" "${files_csv}" "0" "${links_checked}" "0" "$([[ -n "${export_ndjson_dir}" ]] && echo unavailable || echo skipped)" "0" ""
    else
        echo "NOTE: lean4 not installed; static zero-sorry/zero-axiom scan PASSED (lean compilation skipped)."
    fi
    exit 0
fi

lean_ver="$("${LEAN_BIN}" --version | head -n 1)"
if [[ "${json_out}" -eq 0 ]]; then
    echo "Using Lean: ${lean_ver}"
fi

theorem_total=0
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
    rm -f "${out}"

    count="$(check_axioms "${LEAN_BIN}" "${f}")"
    theorem_total=$((theorem_total + count))
    if [[ "${json_out}" -eq 0 ]]; then
        echo "lean check + axioms OK (${count} theorems): ${f}"
    fi
done

export_status="skipped"
exported_theorems=0
exported_files=()
if [[ -n "${export_ndjson_dir}" ]]; then
    LEANEXPORT_BIN="${LEANEXPORT:-$(command -v leanexport || true)}"
    if [[ -z "${LEANEXPORT_BIN}" ]] || [[ ! -x "${LEANEXPORT_BIN}" ]]; then
        export_status="unavailable"
        if [[ "${json_out}" -eq 0 ]]; then
            echo "NOTE: leanexport unavailable (requires lean4 >= 4.35.0); skipping NDJSON export."
        fi
    else
        export_status="ok"
        for f in "${files[@]}"; do
            ecount="$(export_ndjson_file "${LEAN_BIN}" "${LEANEXPORT_BIN}" "${f}" "${export_ndjson_dir}")"
            exported_theorems=$((exported_theorems + ecount))
            exported_files+=("$(basename "${f}" .lean).ndjson")
            if [[ "${json_out}" -eq 0 ]]; then
                echo "leanexport NDJSON 3.1.0 OK (${ecount} theorems): ${export_ndjson_dir}/$(basename "${f}" .lean).ndjson"
            fi
        done
    fi
fi

exported_csv="$(IFS=,; echo "${exported_files[*]}")"
if [[ "${json_out}" -eq 1 ]]; then
    emit_json "${lean_ver}" "${files_csv}" "${theorem_total}" "${links_checked}" "1" "${export_status}" "${exported_theorems}" "${exported_csv}"
fi
