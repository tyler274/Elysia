#!/usr/bin/env bash
# Boots the x86_64 Elysia kernel under QEMU q35 with root on an unencrypted
# OpenZFS pool (`root=zfs:<dataset>`) and checks for clean mount and
# `ELYSIA_EXIT=0`. The pool image must be a raw vdev image with ZFS labels at
# offset 0 (for example, formatted with `elysia-zfs-cli`'s `format_pool`,
# created on a file vdev, or extracted from GPT partition 1).
#
# Usage:
#   scripts/test_x86_64_zfs_root_smoke.sh [--kernel PATH] --pool-image PATH [--dataset DS]
#                                         [--init PATH] [--expect PATTERN]
set -euo pipefail

kernel="target/x86_64-unknown-none/release/elysia"
pool_img=""
dataset="rpool/elysia/root"
init_path="/sbin/init"
expect_pat="ELYSIA_EXIT=0"
timeout_s=180

while [[ $# -gt 0 ]]; do
    case "$1" in
        --kernel) kernel="$2"; shift 2 ;;
        --pool-image) pool_img="$2"; shift 2 ;;
        --dataset) dataset="$2"; shift 2 ;;
        --init) init_path="$2"; shift 2 ;;
        --expect) expect_pat="$2"; shift 2 ;;
        --timeout) timeout_s="$2"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

[[ -f "${kernel}" ]] || { echo "ERROR: kernel not found: ${kernel}" >&2; exit 2; }
[[ -f "${pool_img}" ]] || { echo "ERROR: pool image not found: ${pool_img}" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

if [[ -z "${FORCE_TCG:-}" && -w /dev/kvm ]]; then
    accel=(-accel kvm -cpu host)
else
    accel=(-accel tcg -cpu max)
fi

set +e
timeout "${timeout_s}" qemu-system-x86_64 -M q35,kernel-irqchip=split "${accel[@]}" \
    -smp 2 -m 2G -nographic -no-reboot -monitor none \
    -drive "if=none,id=zpool0,file=${pool_img},format=raw,snapshot=on" \
    -device virtio-blk-pci,drive=zpool0,serial=elysia-zpool0 \
    -kernel "${kernel}" \
    -append "console=ttyS0 root=zfs:${dataset} --init=${init_path}" >"${work}/serial.log" 2>&1
status=$?
set -e
cat "${work}/serial.log"

if [[ ${status} -ne 0 ]]; then
    echo "ERROR: QEMU exited with status ${status}" >&2
    exit 1
fi
for marker in "Mounted x86_64 root FS (zfs, dataset=${dataset})" "${expect_pat}" "ELYSIA_EXIT=0"; do
    grep -aqF "${marker}" "${work}/serial.log" || {
        echo "ERROR: missing serial marker: ${marker}" >&2
        exit 1
    }
done
if grep -aqi "panicked" "${work}/serial.log"; then
    echo "ERROR: kernel panicked" >&2
    exit 1
fi
echo "x86_64 ZFS root smoke passed (${dataset}, ${accel[1]})"
