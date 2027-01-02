#!/usr/bin/env bash
# Headless QEMU q35 + OVMF swap deadlock & live SwapBypassStats stress runner (DAB-3517).
#
# Packages `elysia.efi` into a temporary FAT32 ESP, boots under OVMF with 128 MiB
# or 256 MiB RAM, captures serial output, and validates SWAP_STRESS_JSON and
# SWAP_BYPASS_LIVE fail-closed with strict JSON types (and optionally invokes
# `elysian-oracle swap-deadlock-gate`).
#
# Usage:
#   ./scripts/verify_swap_stress_qemu.sh --elysia-efi <elysia.efi> \
#       [--rootfs <ext4.img>] [--smp 1|2|4] \
#       [--ram-mib 128|256] [--accel auto|kvm|tcg] [--timeout <sec>] \
#       [--oracle-bin <elysian-oracle>] [--allow-inactive-bypass] [--dry-run]
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: ./scripts/verify_swap_stress_qemu.sh --elysia-efi <elysia.efi> [OPTIONS]
  --elysia-efi <path>        Path to elysia.efi (required)
  --rootfs <ext4.img>        Optional ext4 rootfs image attached as virtio-blk
  --smp <1|2|4>              vCPU count (default: 2)
  --ram-mib <128|256>        Guest RAM in MiB (default: 128)
  --accel <auto|kvm|tcg>     QEMU accelerator (default: auto)
  --timeout <sec>            QEMU timeout in seconds (default: 90)
  --oracle-bin <path>        Optional elysian-oracle executable
  --allow-inactive-bypass    Do not require live swap bypass activity
  --dry-run                  Validate arguments and print plan without booting
  -h, --help                 Show this help
USAGE
}

require_arg() {
    if [ "$#" -lt 2 ]; then
        echo "ERROR: $1 requires a value" >&2
        exit 2
    fi
}

ELYSIA_EFI=""
ROOTFS_IMG=""
SMP_CPUS="${ELYSIA_SWAP_SMP:-2}"
RAM_MIB="${ELYSIA_SWAP_RAM_MIB:-128}"
QEMU_ACCEL="${QEMU_ACCEL:-auto}"
QEMU_TIMEOUT="${QEMU_TIMEOUT:-90}"
ORACLE_BIN=""
REQUIRE_LIVE_BYPASS="${ELYSIA_SWAP_REQUIRE_LIVE_BYPASS:-1}"
DRY_RUN=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --elysia-efi) require_arg "$@"; ELYSIA_EFI="$2"; shift 2 ;;
        --rootfs) require_arg "$@"; ROOTFS_IMG="$2"; shift 2 ;;
        --smp) require_arg "$@"; SMP_CPUS="$2"; shift 2 ;;
        --ram-mib) require_arg "$@"; RAM_MIB="$2"; shift 2 ;;
        --accel) require_arg "$@"; QEMU_ACCEL="$2"; shift 2 ;;
        --timeout) require_arg "$@"; QEMU_TIMEOUT="$2"; shift 2 ;;
        --oracle-bin) require_arg "$@"; ORACLE_BIN="$2"; shift 2 ;;
        --allow-inactive-bypass) REQUIRE_LIVE_BYPASS="0"; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -n "${ELYSIA_EFI}" ] && [ -f "${ELYSIA_EFI}" ] || { echo "ERROR: --elysia-efi not found: ${ELYSIA_EFI}" >&2; exit 2; }
if [ -n "${ROOTFS_IMG}" ] && [ ! -f "${ROOTFS_IMG}" ]; then
    echo "ERROR: --rootfs not found: ${ROOTFS_IMG}" >&2
    exit 2
fi
case "${SMP_CPUS}" in
    1|2|4) ;;
    *) echo "ERROR: --smp must be 1, 2, or 4 (got: ${SMP_CPUS})" >&2; exit 2 ;;
esac
case "${RAM_MIB}" in
    128|256) ;;
    *) echo "ERROR: --ram-mib must be 128 or 256 (got: ${RAM_MIB})" >&2; exit 2 ;;
esac
case "${QEMU_ACCEL}" in
    auto|kvm|tcg) ;;
    *) echo "ERROR: invalid --accel value: ${QEMU_ACCEL}" >&2; exit 2 ;;
esac
if ! [[ "${QEMU_TIMEOUT}" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: --timeout must be a positive integer (got: ${QEMU_TIMEOUT})" >&2
    exit 2
fi
if [ "${DRY_RUN}" -eq 1 ]; then
    echo "DRY_RUN: elysia_efi=${ELYSIA_EFI} rootfs=${ROOTFS_IMG:-none} smp=${SMP_CPUS} ram_mib=${RAM_MIB} accel=${QEMU_ACCEL} timeout=${QEMU_TIMEOUT} require_live_bypass=${REQUIRE_LIVE_BYPASS}"
    exit 0
fi

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
PARTED_BIN="${PARTED_BIN:-parted}"
MKFS_VFAT_BIN="${MKFS_VFAT_BIN:-mkfs.vfat}"
MMD_BIN="${MMD_BIN:-mmd}"
MCOPY_BIN="${MCOPY_BIN:-mcopy}"

for cmd in "${QEMU_BIN}" "${PARTED_BIN}" "${MKFS_VFAT_BIN}" "${MMD_BIN}" "${MCOPY_BIN}" python3; do
    command -v "${cmd}" >/dev/null 2>&1 || { echo "ERROR: required command not found: ${cmd}" >&2; exit 1; }
done

detect_ovmf() {
    if [ -n "${OVMF_CODE_PATH:-}" ] && [ -n "${OVMF_VARS_PATH:-}" ]; then
        [ -f "${OVMF_CODE_PATH}" ] && [ -f "${OVMF_VARS_PATH}" ] && return 0
        echo "ERROR: OVMF_CODE_PATH/OVMF_VARS_PATH not found" >&2
        exit 1
    fi
    local pairs=(
        "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
        "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"
        "/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd"
        "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
    )
    local pair code vars
    for pair in "${pairs[@]}"; do
        code="${pair%%:*}"
        vars="${pair#*:}"
        if [ -f "${code}" ] && [ -f "${vars}" ]; then
            OVMF_CODE_PATH="${code}"
            OVMF_VARS_PATH="${vars}"
            return 0
        fi
    done
    echo "ERROR: OVMF firmware not found; set OVMF_CODE_PATH and OVMF_VARS_PATH" >&2
    exit 1
}

detect_ovmf

if [ "${QEMU_ACCEL}" = "auto" ]; then
    if [ -w /dev/kvm ]; then
        ACCEL_ARG="kvm"
    else
        ACCEL_ARG="tcg"
    fi
else
    ACCEL_ARG="${QEMU_ACCEL}"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT
SERIAL_LOG="${WORK_DIR}/serial.log"
VARS_COPY="${WORK_DIR}/OVMF_VARS.fd"
ESP_IMG="${WORK_DIR}/esp.img"
ESP_PART="${WORK_DIR}/esp.part"

cp "${OVMF_VARS_PATH}" "${VARS_COPY}"
chmod u+w "${VARS_COPY}"

truncate -s 40M "${ESP_IMG}"
"${PARTED_BIN}" --script "${ESP_IMG}" mklabel gpt >/dev/null 2>&1
"${PARTED_BIN}" --script "${ESP_IMG}" mkpart primary fat32 1MiB 39MiB >/dev/null 2>&1
"${PARTED_BIN}" --script "${ESP_IMG}" set 1 esp on >/dev/null 2>&1

truncate -s 38M "${ESP_PART}"
"${MKFS_VFAT_BIN}" -F 32 -n EFI "${ESP_PART}" >/dev/null
"${MMD_BIN}" -i "${ESP_PART}" ::/EFI ::/EFI/BOOT
"${MCOPY_BIN}" -i "${ESP_PART}" "${ELYSIA_EFI}" ::/EFI/BOOT/BOOTX64.EFI

dd if="${ESP_PART}" of="${ESP_IMG}" bs=1M seek=1 conv=notrunc status=none
rm -f "${ESP_PART}"

QEMU_ARGS=(
    -machine "q35,accel=${ACCEL_ARG}"
    -smp "${SMP_CPUS}"
    -m "${RAM_MIB}"
    -nodefaults
    -no-reboot
    -display none
    -serial "file:${SERIAL_LOG}"
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE_PATH}"
    -drive "if=pflash,format=raw,file=${VARS_COPY}"
    -drive "if=none,id=esp,format=raw,readonly=on,file=${ESP_IMG}"
    -device "virtio-blk-pci,drive=esp,bootindex=1"
)
if [ -n "${ROOTFS_IMG}" ]; then
    QEMU_ARGS+=(
        -drive "if=none,id=rootfs,format=raw,file=${ROOTFS_IMG}"
        -device "virtio-blk-pci,drive=rootfs,bootindex=2"
    )
fi
if [ "${ACCEL_ARG}" = "kvm" ]; then
    QEMU_ARGS+=(-cpu host)
else
    QEMU_ARGS+=(-cpu qemu64,+x2apic)
fi

timeout --foreground "${QEMU_TIMEOUT}" "${QEMU_BIN}" "${QEMU_ARGS[@]}" || true

if [ ! -s "${SERIAL_LOG}" ]; then
    echo "ERROR: empty serial log from QEMU swap stress run" >&2
    exit 1
fi

python3 - "${SERIAL_LOG}" "${REQUIRE_LIVE_BYPASS}" <<'PY'
import json
import sys

path = sys.argv[1]
require_live = sys.argv[2] == "1"

def is_strict_int(val):
    return isinstance(val, int) and not isinstance(val, bool)

def extract_last(prefix):
    found = None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            idx = line.find(prefix)
            if idx != -1:
                found = line[idx + len(prefix):].strip()
    return found

payload = extract_last("SWAP_STRESS_JSON=")
if payload is None:
    print("ERROR: SWAP_STRESS_JSON line not found in serial log", file=sys.stderr)
    sys.exit(1)

data = json.loads(payload)
if not isinstance(data, dict):
    print("ERROR: SWAP_STRESS_JSON must be a JSON object", file=sys.stderr)
    sys.exit(1)

zero_keys = (
    "alloc_count",
    "txg_wait_count",
    "arc_alloc_count",
    "zil_commit_count",
    "checksum_mismatches",
)
int_keys = zero_keys + ("non_swappable_refusals", "max_latency_us")
bool_keys = ("ebusy_snapshot", "ebusy_destroy", "swapoff_ok")

missing = [k for k in (int_keys + bool_keys) if k not in data]
if missing:
    print(f"ERROR: missing SWAP_STRESS_JSON keys: {missing}", file=sys.stderr)
    sys.exit(1)

failures = []
for k in int_keys:
    if not is_strict_int(data[k]) or data[k] < 0:
        failures.append(f"{k}={data[k]!r} (expected non-negative int)")
for k in zero_keys:
    if is_strict_int(data[k]) and data[k] != 0:
        failures.append(f"{k}={data[k]} (expected 0)")
if is_strict_int(data["non_swappable_refusals"]) and data["non_swappable_refusals"] < 5:
    failures.append(f"non_swappable_refusals={data['non_swappable_refusals']} (expected >= 5)")
for k in bool_keys:
    if not isinstance(data[k], bool):
        failures.append(f"{k}={data[k]!r} (expected bool)")
    elif data[k] is not True:
        failures.append(f"{k}={data[k]} (expected True)")

live_raw = extract_last("SWAP_BYPASS_LIVE=")
if live_raw is None:
    failures.append("SWAP_BYPASS_LIVE line not found in serial log")
else:
    live = json.loads(live_raw)
    if not isinstance(live, dict):
        failures.append("SWAP_BYPASS_LIVE must be a JSON object")
    else:
        for k in ("active", "reads", "writes"):
            if k not in live or not is_strict_int(live[k]) or live[k] < 0:
                failures.append(f"live.{k}={live.get(k)!r} (expected non-negative int)")
        if require_live:
            if live.get("active") != 1:
                failures.append(f"live.active={live.get('active')!r} (expected 1)")
            if is_strict_int(live.get("reads")) and is_strict_int(live.get("writes")):
                if live["reads"] + live["writes"] == 0:
                    failures.append("live.reads+live.writes==0 (bypass path never ran)")

if failures:
    print(f"ERROR: swap stress gate failed: {failures}", file=sys.stderr)
    sys.exit(1)

print(f"PASS: swap stress gate verified ({payload})")
PY

if [ -n "${ORACLE_BIN}" ]; then
    [ -x "${ORACLE_BIN}" ] || { echo "ERROR: --oracle-bin not executable: ${ORACLE_BIN}" >&2; exit 2; }
    "${ORACLE_BIN}" swap-deadlock-gate --input "${SERIAL_LOG}"
fi
