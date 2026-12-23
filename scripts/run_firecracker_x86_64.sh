#!/usr/bin/env bash
set -euo pipefail

# Runs an x86_64 Elysia PVH kernel ELF in Firecracker (via `elysia-firecracker` if
# available, or directly via `firecracker` on PATH) and asserts clean
# `ELYSIA_EXIT=0` completion.

base="$( cd "$( dirname "${BASH_SOURCE[0]}" )"/.. && pwd )"
kernel="$base/target/x86_64-unknown-none/release/elysia"
rootfs="$base/elysia-x86_64.img"
use_rootfs=1
vcpus=4
mem_mib=512
timeout_secs=30
init_path="/bin/usertest"
filter=""
nix_store_img=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --kernel) kernel="$2"; shift 2 ;;
        --rootfs) rootfs="$2"; use_rootfs=1; shift 2 ;;
        --nix-store) nix_store_img="$2"; shift 2 ;;
        --no-rootfs) use_rootfs=0; shift ;;
        --vcpus) vcpus="$2"; shift 2 ;;
        --mem-mib) mem_mib="$2"; shift 2 ;;
        --timeout) timeout_secs="$2"; shift 2 ;;
        --init) init_path="$2"; shift 2 ;;
        --filter) filter="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [--kernel ELF] [--rootfs IMG | --no-rootfs] [--nix-store SQUASHFS] [--vcpus N] [--mem-mib N] [--timeout S] [--init PATH] [--filter STR]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [ ! -f "$kernel" ]; then
    echo "Kernel ELF not found: $kernel" >&2
    exit 1
fi

if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    echo "error: /dev/kvm is missing or not read/write accessible" >&2
    exit 125
fi

tmpdir="$(mktemp -d -t elysia-fc.XXXXXX)"
cleanup() {
    rm -rf "$tmpdir"
}
trap cleanup EXIT

boot_args="console=ttyS0 reboot=k panic=1 pci=off i8042.noaux i8042.nomux i8042.dumbkbd"
if [ "$use_rootfs" -eq 1 ]; then
    if [ ! -f "$rootfs" ]; then
        echo "Rootfs image not found: $rootfs (run ./scripts/create-image-x86_64.sh)" >&2
        exit 1
    fi
    scratch_img="$tmpdir/elysia-x86_64-run.img"
    cp "$rootfs" "$scratch_img"
    extra_args="--init=$init_path --rootfs=ext4fs --automount=/dev,devfs --automount=/tmp,tmpfs --automount=/proc,procfs --automount=/sys,sysfs"
    if [ -n "$nix_store_img" ]; then
        if [ ! -f "$nix_store_img" ]; then
            echo "Nix store SquashFS image not found: $nix_store_img" >&2
            exit 1
        fi
        extra_args="$extra_args --automount=/nix/store,squashfs"
    fi
    if [ -n "$filter" ]; then
        extra_args="$extra_args --init-arg=$filter"
    fi
fi

# Prefer `elysia-firecracker` when available (or configured via $ELYSIA_FIRECRACKER).
if [ -n "${ELYSIA_FIRECRACKER:-}" ] || command -v elysia-firecracker &> /dev/null; then
    runner="${ELYSIA_FIRECRACKER:-elysia-firecracker}"
    if [ "$use_rootfs" -eq 1 ]; then
        if [ -n "$nix_store_img" ]; then
            exec $runner \
                --kernel "$kernel" \
                --no-initrd \
                --rw-rootfs "$scratch_img" \
                --ro-drive "$nix_store_img" \
                --vcpus "$vcpus" \
                --mem-mib "$mem_mib" \
                --timeout "$timeout_secs" \
                --extra-boot-args="$extra_args"
        else
            exec $runner \
                --kernel "$kernel" \
                --no-initrd \
                --no-rootfs \
                --scratch-disk "$scratch_img" \
                --vcpus "$vcpus" \
                --mem-mib "$mem_mib" \
                --timeout "$timeout_secs" \
                --extra-boot-args="$extra_args"
        fi
    else
        exec $runner \
            --kernel "$kernel" \
            --no-initrd \
            --no-rootfs \
            --vcpus "$vcpus" \
            --mem-mib "$mem_mib" \
            --timeout "$timeout_secs"
    fi
fi

# Fallback: invoke upstream `firecracker --no-api --config-file ...` directly.
fc_bin="${FIRECRACKER_BIN:-firecracker}"
if ! command -v "$fc_bin" &> /dev/null; then
    echo "error: neither elysia-firecracker nor firecracker found on PATH" >&2
    exit 125
fi

full_boot_args="$boot_args"
drives_json="[]"
if [ "$use_rootfs" -eq 1 ]; then
    full_boot_args="$boot_args $extra_args"
    if [ -n "$nix_store_img" ]; then
        drives_json="[{\"drive_id\":\"rootfs\",\"path_on_host\":\"$scratch_img\",\"is_root_device\":false,\"is_read_only\":false},{\"drive_id\":\"nix_store\",\"path_on_host\":\"$nix_store_img\",\"is_root_device\":false,\"is_read_only\":true}]"
    else
        drives_json="[{\"drive_id\":\"rootfs\",\"path_on_host\":\"$scratch_img\",\"is_root_device\":false,\"is_read_only\":false}]"
    fi
fi

cat > "$tmpdir/config.json" <<EOF
{
  "boot-source": {
    "kernel_image_path": "$kernel",
    "boot_args": "$full_boot_args"
  },
  "drives": $drives_json,
  "machine-config": {
    "vcpu_count": $vcpus,
    "mem_size_mib": $mem_mib,
    "smt": false
  }
}
EOF

serial_log="$tmpdir/serial.log"
set +e
timeout --foreground "${timeout_secs}s" "$fc_bin" --no-api --config-file "$tmpdir/config.json" < /dev/null | tee "$serial_log"
fc_rc=$?
set -e

exit_line="$(grep -E 'ELYSIA_EXIT=[0-9]+' "$serial_log" | tail -n 1 || true)"
if [ -z "$exit_line" ]; then
    echo "elysia-firecracker: missing ELYSIA_EXIT sentinel (firecracker rc=$fc_rc)" >&2
    exit 124
fi

guest_rc="${exit_line##*ELYSIA_EXIT=}"
guest_rc="${guest_rc//[$'\r\n ']/}"
exit "$guest_rc"
