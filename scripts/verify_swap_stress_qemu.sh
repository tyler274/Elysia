#!/usr/bin/env bash
# Headless QEMU q35 swap deadlock & live SwapBypassStats stress runner (DAB-3517).
#
# Boots an Elysia x86_64 image with 128 MiB or 256 MiB RAM, captures serial
# output, and validates SWAP_STRESS_JSON fail-closed against zero-reentry and
# integrity invariants (and optionally invokes `elysian-oracle swap-deadlock-gate`).
#
# Usage:
#   ./scripts/verify_swap_stress_qemu.sh --elysia-efi <elysia.efi> \
#       [--ram-mib 128|256] [--accel auto|kvm|tcg] [--timeout <sec>] \
#       [--oracle-bin <elysian-oracle>]
set -euo pipefail

ELYSIA_EFI=""
RAM_MIB="${ELYSIA_SWAP_RAM_MIB:-128}"
QEMU_ACCEL="${QEMU_ACCEL:-auto}"
QEMU_TIMEOUT="${QEMU_TIMEOUT:-90}"
ORACLE_BIN=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --elysia-efi) ELYSIA_EFI="$2"; shift 2 ;;
        --ram-mib) RAM_MIB="$2"; shift 2 ;;
        --accel) QEMU_ACCEL="$2"; shift 2 ;;
        --timeout) QEMU_TIMEOUT="$2"; shift 2 ;;
        --oracle-bin) ORACLE_BIN="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -n "${ELYSIA_EFI}" ] && [ -f "${ELYSIA_EFI}" ] || { echo "ERROR: --elysia-efi not found: ${ELYSIA_EFI}" >&2; exit 2; }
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

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
command -v "${QEMU_BIN}" >/dev/null 2>&1 || { echo "ERROR: required command not found: ${QEMU_BIN}" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: required command not found: python3" >&2; exit 1; }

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

timeout --foreground "${QEMU_TIMEOUT}" "${QEMU_BIN}" \
    -machine q35 \
    -accel "${ACCEL_ARG}" \
    -m "${RAM_MIB}M" \
    -smp 2 \
    -display none \
    -no-reboot \
    -serial "file:${SERIAL_LOG}" \
    -kernel "${ELYSIA_EFI}" \
    -append "swap_ram_mib=${RAM_MIB}" || true

if [ ! -s "${SERIAL_LOG}" ]; then
    echo "ERROR: empty serial log from QEMU swap stress run" >&2
    exit 1
fi

python3 - "${SERIAL_LOG}" <<'PY'
import json
import sys

prefix = "SWAP_STRESS_JSON="
path = sys.argv[1]
payload = None
with open(path, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        idx = line.find(prefix)
        if idx != -1:
            payload = line[idx + len(prefix):].strip()

if payload is None:
    print("ERROR: SWAP_STRESS_JSON line not found in serial log", file=sys.stderr)
    sys.exit(1)

data = json.loads(payload)
required = [
    "alloc_count",
    "txg_wait_count",
    "arc_alloc_count",
    "zil_commit_count",
    "non_swappable_refusals",
    "ebusy_snapshot",
    "ebusy_destroy",
    "checksum_mismatches",
    "swapoff_ok",
    "max_latency_us",
]
missing = [k for k in required if k not in data]
if missing:
    print(f"ERROR: missing SWAP_STRESS_JSON keys: {missing}", file=sys.stderr)
    sys.exit(1)

failures = []
for zero_key in ("alloc_count", "txg_wait_count", "arc_alloc_count", "zil_commit_count", "checksum_mismatches"):
    if data[zero_key] != 0:
        failures.append(f"{zero_key}={data[zero_key]} (expected 0)")
if data["non_swappable_refusals"] < 5:
    failures.append(f"non_swappable_refusals={data['non_swappable_refusals']} (expected >= 5)")
for bool_key in ("ebusy_snapshot", "ebusy_destroy", "swapoff_ok"):
    if data[bool_key] is not True:
        failures.append(f"{bool_key}={data[bool_key]} (expected True)")

if failures:
    print(f"ERROR: swap stress gate failed: {failures}", file=sys.stderr)
    sys.exit(1)

print(f"PASS: swap stress gate verified ({payload})")
PY

if [ -n "${ORACLE_BIN}" ]; then
    [ -x "${ORACLE_BIN}" ] || { echo "ERROR: --oracle-bin not executable: ${ORACLE_BIN}" >&2; exit 2; }
    "${ORACLE_BIN}" swap-deadlock-gate --input "${SERIAL_LOG}"
fi
