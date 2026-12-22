#!/usr/bin/env bash
# Builds the self-contained Elysia x86_64 UEFI PE32+ EFI-stub / UKI (`elysia.efi`).
#
# Usage:
#   ./scripts/build-uefi-x86_64.sh [--debug] [--out <path>] [--kernel-elf <path>]
#                                  [--uefi-linker <path>] [--cmdline <default_cmdline>]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="release"
OUT_PATH="${REPO_ROOT}/build/elysia-x86_64.efi"
KERNEL_ELF=""
UEFI_LINKER=""
DEFAULT_CMDLINE=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --debug)
            PROFILE="debug"
            shift
            ;;
        --release)
            PROFILE="release"
            shift
            ;;
        --out)
            OUT_PATH="$2"
            shift 2
            ;;
        --kernel-elf)
            KERNEL_ELF="$2"
            shift 2
            ;;
        --uefi-linker)
            UEFI_LINKER="$2"
            shift 2
            ;;
        --cmdline)
            DEFAULT_CMDLINE="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "${REPO_ROOT}/build" "$(dirname "${OUT_PATH}")"

if [ -z "${KERNEL_ELF}" ]; then
    if [ "${PROFILE}" = "release" ]; then
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --target x86_64-unknown-none
        KERNEL_ELF="${REPO_ROOT}/target/x86_64-unknown-none/release/elysia"
    else
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --target x86_64-unknown-none
        KERNEL_ELF="${REPO_ROOT}/target/x86_64-unknown-none/debug/elysia"
    fi
fi

# Strip debug sections from a staging copy so the embedded UKI stays compact (~2 MiB)
# while preserving `.note.Xen` / `.note.Elysia` and leaving the unstripped kernel ELF intact.
STAGED_ELF="${REPO_ROOT}/build/elysia-x86_64-stripped.elf"
SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
LLVM_OBJCOPY="${SYSROOT}/lib/rustlib/${HOST_TRIPLE}/bin/llvm-objcopy"
if [ -x "${LLVM_OBJCOPY}" ]; then
    "${LLVM_OBJCOPY}" --strip-debug "${KERNEL_ELF}" "${STAGED_ELF}"
elif command -v objcopy >/dev/null 2>&1; then
    objcopy --strip-debug "${KERNEL_ELF}" "${STAGED_ELF}"
else
    cp "${KERNEL_ELF}" "${STAGED_ELF}"
fi

CARGO_ARGS=(build --manifest-path "${REPO_ROOT}/Cargo.toml" -p elysia-uefi --target x86_64-unknown-uefi)
if [ "${PROFILE}" = "release" ]; then
    CARGO_ARGS+=(--release)
fi

BUILD_ENV=(ELYSIA_KERNEL_ELF="${STAGED_ELF}")
if [ -n "${DEFAULT_CMDLINE}" ]; then
    BUILD_ENV+=(ELYSIA_DEFAULT_CMDLINE="${DEFAULT_CMDLINE}")
fi
if [ -n "${UEFI_LINKER}" ]; then
    BUILD_ENV+=(RUSTFLAGS="-Clinker=${UEFI_LINKER}")
    CARGO_ARGS+=(--target-dir "${REPO_ROOT}/target/uefi-custom-linker")
    TARGET_BASE="${REPO_ROOT}/target/uefi-custom-linker"
else
    TARGET_BASE="${REPO_ROOT}/target"
fi

env "${BUILD_ENV[@]}" cargo "${CARGO_ARGS[@]}"

BUILT_EFI="${TARGET_BASE}/x86_64-unknown-uefi/${PROFILE}/elysia-uefi.efi"
cp "${BUILT_EFI}" "${OUT_PATH}"
echo "Built Elysia x86_64 UEFI UKI: ${OUT_PATH} ($(ls -lh "${OUT_PATH}" | awk '{print $5}'))"
