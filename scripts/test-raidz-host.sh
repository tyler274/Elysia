#!/usr/bin/env bash
# Runs usertest/raidz_host.rs, the host test of the kernel's shared RAIDZ VFS
# device, against the OpenZFS 2.4.5 RAIDZ1 fixture in usertest/fixtures.
#
# zdb must be on PATH; the test fails rather than skipping the OpenZFS check.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${TMPDIR:-/tmp}/elysia-raidz-host
target_dir=${CARGO_TARGET_DIR:-$work/target}
fixtures=$work/fixtures
mkdir -p "$fixtures"

for zst in "$root"/usertest/fixtures/m5b-raidz1/*.img.zst; do
    zstd -q -d -f "$zst" -o "$fixtures/$(basename "$zst" .zst)"
done
(cd "$fixtures" && sha256sum -c --quiet "$root/usertest/fixtures/m5b-raidz1/SHA256SUMS")

# Build elysia-zfs-ioctl (which depends on elysia-zfs) so both crates share one
# exact dependency hash, then pass both artifacts and dependency search dirs.
json_log=$work/build.json
(cd "$root/crates/zfs/elysia-zfs-ioctl" &&
    CARGO_TARGET_DIR=$target_dir cargo build --release \
        --target x86_64-unknown-linux-gnu --message-format=json > "$json_log")

externs=()
for crate in elysia-zfs elysia-zfs-ioctl; do
    files=$(grep "\"name\":\"${crate//-/_}\"" "$json_log" | grep -o '"filenames":\[[^]]*\]' | tail -n 1 | grep -o '/[^"]*\.r\(lib\|meta\)')
    [ -n "$files" ] || { echo "no artifacts for $crate" >&2; exit 1; }
    for f in $files; do
        externs+=(--extern "${crate//-/_}=$f")
        if [ "$crate" = "elysia-zfs" ]; then
            externs+=(-L "dependency=$(dirname "$f")")
        fi
    done
done

rustc --edition=2024 --test --cfg elysia_zfs_host -O "${externs[@]}" \
    "$root/usertest/raidz_host.rs" -o "$work/raidz_host"

zdb -V 2>/dev/null | grep -m1 '^zfs-' || true
ELYSIA_ZFS_M5B_ORACLE_DIR=$fixtures ELYSIA_ZFS_REQUIRE_ZDB=1 "$work/raidz_host" "$@"
