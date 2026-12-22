#!/usr/bin/env bash
# Reports how much of the Elysia source tree is free of `unsafe` and how large
# the trusted computing base (TCB) is.
#
# Usage: scripts/tcb-coverage-report.sh [--json] [--markdown] [ROOT]
#
# Metrics (production sources only; `fuzz/`, `tests/`, `benches/`, `target/`
# and `#[cfg(test)]` modules are skipped when counting `unsafe` sites):
#
#   crate_forbid_pct  LOC in crates whose lib.rs has `#![forbid(unsafe_code)]`,
#                     over all LOC in crates/ (including crates/kernel/, crates/macros/, crates/boot/elysia-uefi/).
#   file_safe_pct     LOC in files with no `unsafe` token, over the same total.
#                     This counts safe kernel modules in crates/kernel/src/ that cannot carry
#                     a crate-level `forbid` because they share a crate with
#                     the TCB.
#   unsafe_sites      Non-comment lines containing an `unsafe` token.
#   ostd_*            Size of the audited elysia-ostd hardware TCB.
#
# The report is informational and always exits 0 on success;
# scripts/tcb-unsafe-audit.sh is the gate.
set -euo pipefail

format=text
root=""
for arg in "$@"; do
    case "${arg}" in
        --json) format=json ;;
        --markdown) format=markdown ;;
        -h | --help)
            sed -n '2,20p' "$0"
            exit 0
            ;;
        *) root="${arg}" ;;
    esac
done

if [[ -z "${root}" ]]; then
    root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
fi
cd "${root}"

list_sources() {
    find "$@" -name '*.rs' \
        -not -path '*/target/*' -not -path '*/fuzz/*' \
        -not -path '*/tests/*' -not -path '*/benches/*' 2>/dev/null | sort
}

# Prints "<unsafe lines> <total lines>" for one file, skipping comments and
# brace-balanced `#[cfg(test)]` items.
scan_file() {
    awk '
        function count_braces(s,    n, i, ch) {
            n = length(s)
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (ch == "{") { depth++; saw_open = 1 }
                else if (ch == "}") { depth-- }
                else if (ch == ";" && !saw_open) { pending_test = 0 }
            }
            if (saw_open && depth <= 0) { in_test = 0; pending_test = 0; saw_open = 0; depth = 0 }
        }
        { total++ }
        /^[[:space:]]*\/\// { next }
        /^[[:space:]]*#\[cfg\(test\)\]/ { pending_test = 1; depth = 0; saw_open = 0; next }
        pending_test { in_test = 1; count_braces($0); next }
        in_test { count_braces($0); next }
        /^[[:space:]]*#!\[(forbid|deny)\(unsafe/ { next }
        /(^|[^a-zA-Z0-9_])unsafe([^a-zA-Z0-9_]|$)/ { hits++ }
        END { printf "%d %d\n", hits + 0, total + 0 }
    ' "$1"
}

total_loc=0
file_safe_loc=0
crate_forbid_loc=0
unsafe_sites=0
declare -A area_sites=()
declare -A area_loc=()

area_of() {
    local f="$1"
    case "${f}" in
        crates/*)
            local c
            c="$(crate_of_file "${f}")"
            if [[ -n "${c}" ]]; then
                echo "${c#crates/}"
            else
                echo "${f#crates/}" | cut -d/ -f1
            fi
            ;;
        crates/core/elysia-lib/*) echo "elysia-lib" ;;
        crates/kernel/src/arch/*) echo "crates/kernel/src/arch/$(echo "${f#crates/kernel/src/arch/}" | cut -d/ -f1)" ;;
        crates/kernel/src/*) echo "crates/kernel/src/$(echo "${f#crates/kernel/src/}" | cut -d/ -f1 | sed 's/\.rs$//')" ;;
    esac
}

forbid_crate() {
    local lib="$1/src/lib.rs"
    [[ -f "${lib}" ]] && grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "${lib}"
}

declare -A crate_is_known=()
declare -A crate_is_forbid=()
crate_src_dirs=()
for dir in crates/* elysia-lib; do
    [[ -d "${dir}" ]] || continue
    if [[ -f "${dir}/Cargo.toml" && -d "${dir}/src" ]]; then
        found_dirs=("${dir}")
    elif [[ "${dir}" == crates/* && ! -f "${dir}/Cargo.toml" ]]; then
        found_dirs=()
        for sub in "${dir}"/*; do
            [[ -f "${sub}/Cargo.toml" && -d "${sub}/src" ]] && found_dirs+=("${sub}")
        done
    else
        continue
    fi
    for cdir in "${found_dirs[@]}"; do
        crate_is_known["${cdir}"]=1
        crate_src_dirs+=("${cdir}/src")
        if forbid_crate "${cdir}"; then
            crate_is_forbid["${cdir}"]=1
        fi
    done
done

crate_of_file() {
    local f="$1"
    case "${f}" in
        crates/core/elysia-lib/*) echo "elysia-lib" ;;
        crates/*)
            local p1 p2
            p1="crates/$(echo "${f#crates/}" | cut -d/ -f1)"
            if [[ -n "${crate_is_known[${p1}]:-}" ]]; then
                echo "${p1}"
            else
                p2="crates/$(echo "${f#crates/}" | cut -d/ -f1-2)"
                if [[ -n "${crate_is_known[${p2}]:-}" ]]; then
                    echo "${p2}"
                fi
            fi
            ;;
    esac
}

while IFS= read -r f; do
    read -r hits loc < <(scan_file "${f}")
    total_loc=$((total_loc + loc))
    unsafe_sites=$((unsafe_sites + hits))
    if [[ "${hits}" -eq 0 ]]; then
        file_safe_loc=$((file_safe_loc + loc))
    fi
    crate_dir="$(crate_of_file "${f}")"
    if [[ -n "${crate_dir}" && -n "${crate_is_forbid[${crate_dir}]:-}" ]]; then
        crate_forbid_loc=$((crate_forbid_loc + loc))
    fi
    area="$(area_of "${f}")"
    area_sites["${area}"]=$(( ${area_sites["${area}"]:-0} + hits ))
    area_loc["${area}"]=$(( ${area_loc["${area}"]:-0} + loc ))
done < <(list_sources "${crate_src_dirs[@]}" src)

ostd_loc=0
ostd_sites=0
if [[ -d crates/core/elysia-ostd/src ]]; then
    while IFS= read -r f; do
        read -r hits loc < <(scan_file "${f}")
        ostd_loc=$((ostd_loc + loc))
        ostd_sites=$((ostd_sites + hits))
    done < <(list_sources crates/core/elysia-ostd/src)
fi

pct() {
    # One decimal place, integer arithmetic only.
    local num="$1" den="$2"
    if [[ "${den}" -eq 0 ]]; then
        echo "0.0"
        return
    fi
    local tenths=$((num * 1000 / den))
    echo "$((tenths / 10)).$((tenths % 10))"
}

crate_pct="$(pct "${crate_forbid_loc}" "${total_loc}")"
file_pct="$(pct "${file_safe_loc}" "${total_loc}")"
tcb_loc=$((total_loc - file_safe_loc))

top_areas() {
    for a in "${!area_sites[@]}"; do
        [[ "${area_sites[${a}]}" -gt 0 ]] && printf '%d %d %s\n' "${area_sites[${a}]}" "${area_loc[${a}]}" "${a}"
    done | sort -k1,1nr -k3,3 | head -n "${1:-15}"
}

case "${format}" in
    json)
        printf '{\n'
        printf '  "total_loc": %d,\n' "${total_loc}"
        printf '  "crate_forbid_loc": %d,\n' "${crate_forbid_loc}"
        printf '  "crate_forbid_pct": %s,\n' "${crate_pct}"
        printf '  "file_safe_loc": %d,\n' "${file_safe_loc}"
        printf '  "file_safe_pct": %s,\n' "${file_pct}"
        printf '  "tcb_file_loc": %d,\n' "${tcb_loc}"
        printf '  "unsafe_sites": %d,\n' "${unsafe_sites}"
        printf '  "ostd_loc": %d,\n' "${ostd_loc}"
        printf '  "ostd_unsafe_sites": %d,\n' "${ostd_sites}"
        printf '  "areas": {'
        sep=""
        while read -r sites loc area; do
            printf '%s\n    "%s": {"unsafe_sites": %d, "loc": %d}' "${sep}" "${area}" "${sites}" "${loc}"
            sep=","
        done < <(top_areas 1000)
        printf '\n  }\n}\n'
        ;;
    markdown)
        echo "### Elysia unsafe coverage"
        echo ""
        echo "| Metric | Value |"
        echo "| --- | --- |"
        echo "| Total LOC (crates/) | ${total_loc} |"
        echo "| LOC under crate-level \`#![forbid(unsafe_code)]\` | ${crate_forbid_loc} (${crate_pct}%) |"
        echo "| LOC in files with no \`unsafe\` | ${file_safe_loc} (${file_pct}%) |"
        echo "| TCB LOC (files containing \`unsafe\`) | ${tcb_loc} |"
        echo "| Production \`unsafe\` sites | ${unsafe_sites} |"
        echo "| elysia-ostd LOC / \`unsafe\` sites | ${ostd_loc} / ${ostd_sites} |"
        echo ""
        echo "| Area | \`unsafe\` sites | LOC |"
        echo "| --- | ---: | ---: |"
        while read -r sites loc area; do
            echo "| \`${area}\` | ${sites} | ${loc} |"
        done < <(top_areas 15)
        ;;
    *)
        echo "=== Elysia unsafe coverage ==="
        printf '  Total LOC:                    %d\n' "${total_loc}"
        printf '  Crate-level forbid(unsafe):   %d LOC (%s%%)\n' "${crate_forbid_loc}" "${crate_pct}"
        printf '  Files with no unsafe:         %d LOC (%s%%)\n' "${file_safe_loc}" "${file_pct}"
        printf '  TCB (files with unsafe):      %d LOC\n' "${tcb_loc}"
        printf '  Production unsafe sites:      %d\n' "${unsafe_sites}"
        printf '  elysia-ostd:                    %d LOC, %d unsafe sites\n' "${ostd_loc}" "${ostd_sites}"
        echo ""
        echo "  Top areas by unsafe sites:"
        while read -r sites loc area; do
            printf '    %-28s %5d sites %7d LOC\n' "${area}" "${sites}" "${loc}"
        done < <(top_areas 15)
        ;;
esac
