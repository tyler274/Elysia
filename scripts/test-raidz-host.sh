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

# Build elysia-zfs-ioctl (which depends on elysia-zfs and zcp) so all crates
# share one exact dependency hash, then pass both .rlib and .rmeta artifacts
# (required when Cargo emits metadata stubs alongside .rmeta) and search dirs.
json_log=$work/build.json
(cd "$root/crates/zfs/elysia-zfs-ioctl" &&
    CARGO_TARGET_DIR=$target_dir cargo build --release \
        --target x86_64-unknown-linux-gnu --message-format=json > "$json_log")

raw_externs=$(python3 -W error -B - "$json_log" <<'PY'
import json
import os
import sys

wanted = ("elysia_zfs", "zcp", "elysia_zfs_ioctl")
found = {}
dep_dirs = []
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target", {})
        name = target.get("name", "")
        if name not in wanted or "lib" not in target.get("crate_types", []):
            continue
        artifacts = [p for p in msg.get("filenames", []) if p.endswith((".rlib", ".rmeta"))]
        if not any(p.endswith(".rlib") for p in artifacts):
            continue
        found[name] = artifacts
        for p in artifacts:
            d = os.path.dirname(p)
            if d not in dep_dirs:
                dep_dirs.append(d)

missing = [name for name in wanted if name not in found]
if missing:
    sys.exit(f"missing rlib artifacts for: {', '.join(missing)}")

for d in dep_dirs:
    print("-L")
    print(f"dependency={d}")
for name in wanted:
    for p in found[name]:
        print("--extern")
        print(f"{name}={p}")
PY
)
mapfile -t externs <<< "$raw_externs"

echo "raidz_host externs: ${externs[*]}" >&2
rustc --edition=2024 --test --cfg elysia_zfs_host -O "${externs[@]}" \
    "$root/usertest/raidz_host.rs" -o "$work/raidz_host"

zdb -V 2>/dev/null | grep -m1 '^zfs-' || true
ELYSIA_ZFS_M5B_ORACLE_DIR=$fixtures ELYSIA_ZFS_REQUIRE_ZDB=1 "$work/raidz_host" "$@"
