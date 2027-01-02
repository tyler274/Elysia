#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PURE_SAFE_CRATES=(
    "crates/sched/atg-sched"
    "crates/security/cve-proofs"
    "crates/drivers/dmabuf-nvme"
    "crates/drivers/drm"
    "crates/drivers/drm-amd"
    "crates/drivers/drm-intel"
    "crates/drivers/drm-msm"
    "crates/security/eac-lockdown"
    "crates/sched/asym-sched"
    "crates/sched/atg"
    "crates/security/bpf"
    "crates/security/bpf-jit"
    "crates/security/caps"
    "crates/core/clone"
    "crates/fs/copy-range"
    "crates/core/cpu"
    "crates/sched/cpufreq-arm"
    "crates/sched/cpufreq"
    "crates/sched/cpufreq-intel"
    "crates/sched/cpufreq-rv"
    "crates/fs/dm-crypt"
    "crates/core/epoll"
    "crates/core/exit-state"
    "crates/core/fd-table"
    "crates/fs/flock"
    "crates/fs/fs-ceph"
    "crates/fs/fs-ext4"
    "crates/fs/fs-anon"
    "crates/fs/fs-bcachefs"
    "crates/fs/fs-cgroup"
    "crates/fs/fs-dev"
    "crates/fs/fs-exfat"
    "crates/fs/fs-f2fs"
    "crates/fs/fs-fat32"
    "crates/fs/fs-flash-tier"
    "crates/fs/fs-nfs"
    "crates/fs/fs-ntfs"
    "crates/fs/fs-overlay"
    "crates/fs/fs-squashfs"
    "crates/fs/fs-sys"
    "crates/fs/fs-tmpfs"
    "crates/fs/fs-xfs"
    "crates/core/futex"
    "crates/fs/inotify"
    "crates/drivers/input"
    "crates/drivers/iommu"
    "crates/core/iov"
    "crates/core/irq-core"
    "crates/core/itimer"
    "crates/drivers/linuxkpi"
    "crates/core/macho"
    "crates/drivers/media"
    "crates/fs/mount"
    "crates/net/net-fw"
    "crates/net/net-msg"
    "crates/net/net-sockopt"
    "crates/net/net-unix"
    "crates/net/net-wg"
    "crates/net/tt-sync"
    "crates/virt/nested-svm"
    "crates/core/ntsync"
    "crates/drivers/nvme"
    "crates/drivers/nvme-core"
    "crates/fs/open-flags"
    "crates/sched/partition"
    "crates/drivers/pci"
    "crates/fs/pipe"
    "crates/core/prctl"
    "crates/core/proc"
    "crates/core/proc-dir"
    "crates/core/proc-vm"
    "crates/core/proc-fmt"
    "crates/core/ptrace"
    "crates/virt/pvclock"
    "crates/core/riscv64"
    "crates/net/rtl8126"
    "crates/sched/rt"
    "crates/core/ftmr"
    "crates/sched/sched-policy"
    "crates/sched/sched-state"
    "crates/security/security"
    "crates/fs/seek"
    "crates/net/socket-desc"
    "crates/fs/stat"
    "crates/fs/stat-abi"
    "crates/fs/statfs-abi"
    "crates/core/sysv-ipc"
    "crates/core/ttd"
    "crates/core/timerfd"
    "crates/drivers/tty"
    "crates/drivers/usb"
    "crates/core/uts"
    "crates/core/userfaultfd"
    "crates/virt/vbs"
    "crates/fs/vfs"
    "crates/virt/vmm"
    "crates/core/wait"
    "crates/net/wireless"
    "crates/fs/xattr"
    "crates/sched/cpufreq-amd"
    "crates/core/perf"
    "crates/drivers/platform"
    "crates/net/rdma"
    "crates/zfs/zcp"
    "crates/core/zswap"
    "crates/sched/elysia-atg-cyrene-sim"
    "crates/core/elysia-lib"
    "crates/core/elysia-fw-tables"
    "crates/drivers/elysia-nv-shim"
    "crates/drivers/elysia-hotswap-ctrl"
    "crates/core/elysia-recover"
    "crates/core/elysia-ttd"
    "crates/virt/vmm-nested-multi"
    "crates/zfs/elysia-zfs"
    "crates/zfs/elysia-zfs-cli"
    "crates/zfs/elysia-zfs-ioctl"
    "crates/security/oci-sandbox"
    "crates/security/security-wire"
    "crates/fs/storage-proto"
    "crates/zfs/zfs-container-lease"
)

AUDITED_CRATES=(
    "crates/core/elysia-core"
    "crates/core/arch"
    "crates/core/sync"
    "crates/core/memory"
    "crates/zfs/elysia-zfs-simd"
    "crates/core/elysia-ostd"
    "crates/virt/elysia-bhyve"
    "crates/virt/elysia-riscv64-virt"
    "crates/kernel"
    "crates/macros"
    "crates/boot/elysia-uefi"
)

STRICT_SAFETY_CRATES=(
    "crates/core/elysia-core"
    "crates/core/arch"
    "crates/core/sync"
    "crates/core/memory"
    "crates/zfs/elysia-zfs-simd"
    "crates/core/elysia-ostd"
    "crates/virt/elysia-bhyve"
    "crates/virt/elysia-riscv64-virt"
)

# Also load optional drop-in classification lists (scripts/tcb-audit.d/*.list)
# and per-crate [package.metadata.elysia] unsafe_audit = "pure-safe"|"audited"
# so parallel PRs adding crates never collide on this script.
contains_crate() {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        [[ "${item}" == "${needle}" ]] && return 0
    done
    return 1
}

if [[ -d "${SCRIPT_DIR}/tcb-audit.d" ]]; then
    for list_file in "${SCRIPT_DIR}"/tcb-audit.d/*.list; do
        [[ -f "${list_file}" ]] || continue
        while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
            line="${raw_line%%#*}"
            line="${line#"${line%%[![:space:]]*}"}"
            line="${line%"${line##*[![:space:]]}"}"
            [[ -n "${line}" ]] || continue
            kind="${line%% *}"
            cpath="${line#* }"
            case "${kind}" in
                pure-safe) contains_crate "${cpath}" "${PURE_SAFE_CRATES[@]}" || PURE_SAFE_CRATES+=("${cpath}") ;;
                audited)   contains_crate "${cpath}" "${AUDITED_CRATES[@]}" || AUDITED_CRATES+=("${cpath}") ;;
                *) echo "ERROR: invalid entry in ${list_file}: ${raw_line}" >&2; exit 1 ;;
            esac
        done < "${list_file}"
    done
fi

# Discover optional [package.metadata.elysia] unsafe_audit declarations.
for meta_toml in crates/*/Cargo.toml crates/*/*/Cargo.toml; do
    [[ -f "${meta_toml}" ]] || continue
    cdir="$(dirname -- "${meta_toml}")"
    audit_kind="$(awk '
        /^\[package\.metadata\.elysia\]/ { in_sec = 1; next }
        /^\[/ { in_sec = 0 }
        in_sec && $0 ~ /^[[:space:]]*unsafe_audit[[:space:]]*=/ {
            val = $0
            sub(/^[^=]*=[[:space:]]*"/, "", val)
            sub(/".*$/, "", val)
            print val
            exit
        }
    ' "${meta_toml}")"
    case "${audit_kind}" in
        "") ;;
        pure-safe) contains_crate "${cdir}" "${PURE_SAFE_CRATES[@]}" || PURE_SAFE_CRATES+=("${cdir}") ;;
        audited)   contains_crate "${cdir}" "${AUDITED_CRATES[@]}" || AUDITED_CRATES+=("${cdir}") ;;
        *) echo "ERROR: invalid unsafe_audit='${audit_kind}' in ${meta_toml}" >&2; exit 1 ;;
    esac
done

# Ensure every crate under crates/ (including domain-grouped crates/<domain>/*) is explicitly classified.
for dir in crates/*; do
    [[ -d "${dir}" ]] || continue
    crate_dirs=()
    if [[ -f "${dir}/Cargo.toml" ]]; then
        crate_dirs=("${dir}")
    else
        for sub in "${dir}"/*; do
            [[ -d "${sub}" && -f "${sub}/Cargo.toml" ]] && crate_dirs+=("${sub}")
        done
    fi
    if [[ "${#crate_dirs[@]}" -eq 0 ]]; then
        echo "ERROR: directory ${dir} under crates/ has no Cargo.toml and no nested crate manifests" >&2
        exit 1
    fi
    for cdir in "${crate_dirs[@]}"; do
        found=0
        for c in "${PURE_SAFE_CRATES[@]}" "${AUDITED_CRATES[@]}"; do
            if [[ "${cdir}" == "${c}" ]]; then
                found=1
                break
            fi
        done
        if [[ "${found}" -eq 0 ]]; then
            echo "ERROR: unclassified crate directory ${cdir}; add it to PURE_SAFE_CRATES or AUDITED_CRATES" >&2
            exit 1
        fi
    done
done

count_loc() {
    local dir="$1"
    if [[ ! -d "${dir}" ]]; then
        echo 0
        return
    fi
    find "${dir}" -name '*.rs' -print0 | xargs -0 cat 2>/dev/null | wc -l
}

echo "=== Pure-Safe Crate Audit (#![forbid(unsafe_code)]) ==="
pure_safe_loc=0
for crate in "${PURE_SAFE_CRATES[@]}"; do
    lib_rs="${crate}/src/lib.rs"
    if ! grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "${lib_rs}"; then
        echo "ERROR: ${lib_rs} is missing #![forbid(unsafe_code)]" >&2
        exit 1
    fi
    # Check for any non-comment `unsafe` token in production sources (brace-aware #[cfg(test)] skip).
    violations="$(awk '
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
        FNR == 1 { in_test = 0; pending_test = 0; saw_open = 0; depth = 0 }
        /^[[:space:]]*\/\// { next }
        /^[[:space:]]*#\[cfg\(test\)\]/ { pending_test = 1; depth = 0; saw_open = 0; next }
        pending_test {
            in_test = 1
            count_braces($0)
            next
        }
        in_test {
            count_braces($0)
            next
        }
        /^[[:space:]]*#!\[forbid\(unsafe_code\)\]/ { next }
        /(^|[^a-zA-Z0-9_])unsafe([^a-zA-Z0-9_]|$)/ {
            printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
    ' $(find "${crate}/src" -name '*.rs' | sort))"
    if [[ -n "${violations}" ]]; then
        echo "ERROR: unsafe token found in pure-safe crate ${crate}:" >&2
        echo "${violations}" >&2
        exit 1
    fi
    loc="$(count_loc "${crate}/src")"
    pure_safe_loc=$((pure_safe_loc + loc))
    printf "  %-32s %6d LOC (forbid(unsafe_code), 0 violations)\n" "${crate}" "${loc}"
done

echo ""
echo "=== Audited TCB Crate Breakdown ==="
tcb_loc=0
for crate in "${AUDITED_CRATES[@]}"; do
    loc="$(count_loc "${crate}/src")"
    tcb_loc=$((tcb_loc + loc))
    undoc="$(awk '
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
        FNR == 1 { delete line; in_test = 0; pending_test = 0; saw_open = 0; depth = 0 }
        { line[FNR] = $0 }
        /^[[:space:]]*\/\// { next }
        /^[[:space:]]*#\[cfg\(test\)\]/ { pending_test = 1; depth = 0; saw_open = 0; next }
        pending_test {
            in_test = 1
            count_braces($0)
            next
        }
        in_test {
            count_braces($0)
            next
        }
        /(^|[^a-zA-Z0-9_])unsafe[[:space:]]*\{/ {
            ok = 0
            for (k = FNR - 8; k <= FNR; k++) {
                if (k >= 1 && (line[k] ~ /SAFETY:/ || line[k] ~ /# Safety/)) ok = 1
            }
            if (!ok) printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
    ' $(find "${crate}/src" -name '*.rs' | sort))"
    undoc_count=0
    if [[ -n "${undoc}" ]]; then
        undoc_count="$(printf "%s\n" "${undoc}" | wc -l)"
    fi
    printf "  %-32s %6d LOC (%d undocumented unsafe blocks)\n" "${crate}" "${loc}" "${undoc_count}"
    for strict in "${STRICT_SAFETY_CRATES[@]}"; do
        if [[ "${crate}" == "${strict}" ]] && [[ "${undoc_count}" -gt 0 ]]; then
            echo "ERROR: ${crate} has undocumented unsafe blocks:" >&2
            echo "${undoc}" >&2
            exit 1
        fi
    done
done

total_loc=$((pure_safe_loc + tcb_loc))
pct_tenths=$((pure_safe_loc * 1000 / total_loc))
echo ""
echo "=== Summary ==="
printf "  Pure-safe LOC: %d / %d (%d.%d%%)\n" "${pure_safe_loc}" "${total_loc}" "$((pct_tenths / 10))" "$((pct_tenths % 10))"
printf "  Audited TCB LOC: %d / %d\n" "${tcb_loc}" "${total_loc}"
echo "TCB unsafe audit PASSED."
