#!/usr/bin/env python3
"""Compute affected crates and transitive reverse-dependency closure for CI.

Uses ``cargo metadata --format-version=1 --no-deps`` and ``git diff`` to decide
which Tier 2 Kani, Loom, and Miri targets need to run on a pull request.

Safety contract:
- Always emits ``full=true`` on non-PR events (``push`` to ``master``,
  ``workflow_dispatch``, ``schedule``), when ``git diff`` or ``cargo metadata``
  fails, or when shared build/policy files change (``Cargo.toml``,
  ``Cargo.lock``, ``rust-toolchain.toml``, ``.github/workflows/ci.yml``,
  ``formal/proof-ratchet.json``, ``scripts/ci-affected-crates.py``).
- On targeted PR runs, returns the transitive reverse-dependency closure inside
  the workspace so editing a library crate triggers Tier 2 checks for all
  dependent crates as well.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict, deque
from pathlib import Path

FULL_TRIGGER_FILES = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        ".cargo/config.toml",
        "rust-toolchain.toml",
        ".github/workflows/ci.yml",
        "formal/proof-ratchet.json",
        "scripts/ci-affected-crates.py",
    }
)

STANDALONE_CRATES: dict[str, str] = {
    "crates/sched/atg-sched": "standalone_atg_sched",
    "crates/sched/elysia-atg-cyrene-sim": "standalone_cyrene_sim",
    "crates/drivers/dmabuf-nvme": "standalone_dmabuf_nvme",
    "crates/fs/storage-proto": "standalone_storage_proto",
    "crates/zfs/elysia-zfs-simd": "standalone_zfs_simd",
}

# Authoritative shard definitions mirroring .github/workflows/ci.yml.
KANI_SHARDS: dict[str, tuple[str, ...]] = {
    "core-mem-arch": (
        "elysia-core",
        "vfs",
        "fs-tmpfs",
        "fs-squashfs",
        "arch",
        "cpu",
        "sync",
        "proc-vm",
        "riscv64",
        "elysia-ostd",
    ),
    "subsys-net-sec": (
        "bpf",
        "bpf-jit",
        "dm-crypt",
        "net-fw",
        "net-wg",
        "net-sockopt",
        "security",
        "vbs",
        "zcp",
        "ttd",
        "rt",
        "elysia-recover",
        "cve-proofs",
        "eac-lockdown",
        "oci-sandbox",
        "zfs-container-lease",
    ),
    "drivers-vmm-rt": (
        "pci",
        "media",
        "usb",
        "vmm",
        "perf",
        "platform",
        "rdma",
        "zswap",
        "ftmr",
        "copy-range",
        "flock",
        "linuxkpi",
        "elysia-nv-shim",
        "cpufreq",
        "cpufreq-amd",
        "cpufreq-arm",
        "cpufreq-intel",
        "drm",
        "drm-amd",
        "drm-intel",
        "drm-msm",
        "vmm-nested-multi",
        "wireless",
    ),
    "posix-ostd": (
        "mount",
        "ntsync",
        "pipe",
        "pvclock",
        "sched-policy",
        "stat",
        "irq-core",
        "open-flags",
        "proc-dir",
        "seek",
        "socket-desc",
        "stat-abi",
        "uts",
        "xattr",
        "caps",
        "exit-state",
        "iov",
        "statfs-abi",
        "macho",
        "asym-sched",
        "atg",
        "cpufreq-rv",
        "elysia-fw-tables",
    ),
}

KANI_ALL_FEATURES: dict[str, tuple[str, ...]] = {
    "core-mem-arch": ("memory",),
    "subsys-net-sec": (),
    "drivers-vmm-rt": (),
    "posix-ostd": (),
}

LOOM_PACKAGES: tuple[str, ...] = (
    "sync",
    "cpu",
    "memory",
    "proc-vm",
    "arch",
    "vmm",
    "perf",
    "rdma",
    "rt",
    "ftmr",
    "ntsync",
    "cpufreq-intel",
    "drm",
    "elysia-nv-shim",
    "rtl8126",
    "zfs-container-lease",
)

MIRI_CORE_PACKAGES: tuple[str, ...] = (
    "elysia-core",
    "vmm",
    "arch",
    "elysia-ostd",
    "memory",
)

MIRI_A_PACKAGES: tuple[str, ...] = (
    "bpf",
    "bpf-jit",
    "sync",
    "cpu",
    "dm-crypt",
    "proc-vm",
    "pci",
    "riscv64",
    "rt",
    "ftmr",
    "elysia-recover",
    "security",
    "ttd",
    "iommu",
    "media",
    "net-fw",
    "net-wg",
    "usb",
    "vbs",
    "elysia-ttd",
    "vfs",
    "fs-tmpfs",
    "fs-squashfs",
    "fs-fat32",
    "fs-ext4",
    "fs-anon",
    "fs-cgroup",
    "fs-dev",
    "fs-overlay",
    "fs-sys",
    "nvme",
    "epoll",
    "fd-table",
    "inotify",
    "net-unix",
    "partition",
    "asym-sched",
    "atg",
    "cpufreq",
    "cpufreq-amd",
    "cpufreq-arm",
    "cpufreq-intel",
    "cpufreq-rv",
)

MIRI_B_PACKAGES: tuple[str, ...] = (
    "proc-fmt",
    "ptrace",
    "timerfd",
    "userfaultfd",
    "perf",
    "platform",
    "rdma",
    "zcp",
    "zswap",
    "clone",
    "futex",
    "input",
    "itimer",
    "net-msg",
    "nested-svm",
    "prctl",
    "sched-state",
    "tty",
    "wait",
    "copy-range",
    "flock",
    "mount",
    "net-sockopt",
    "pipe",
    "pvclock",
    "sched-policy",
    "stat",
    "irq-core",
    "open-flags",
    "proc-dir",
    "seek",
    "socket-desc",
    "stat-abi",
    "uts",
    "xattr",
    "caps",
    "exit-state",
    "iov",
    "statfs-abi",
    "macho",
    "linuxkpi",
    "elysia-nv-shim",
    "cve-proofs",
    "drm",
    "drm-amd",
    "drm-intel",
    "drm-msm",
    "eac-lockdown",
    "oci-sandbox",
    "vmm-nested-multi",
    "zfs-container-lease",
    "wireless",
    "elysia-bhyve",
    "elysia-fw-tables",
    "ntsync",
)


def compute_reverse_closure(
    pkg_dirs: dict[str, str],
    reverse_deps: dict[str, set[str]],
    changed_files: list[str],
) -> tuple[bool, set[str], set[str]]:
    """Return ``(full, affected_workspace_pkgs, affected_standalone_keys)``."""
    for rel in changed_files:
        norm = rel.strip().removeprefix("./")
        if norm in FULL_TRIGGER_FILES:
            return True, set(), set()

    # Match longest directory prefix so nested crates resolve cleanly.
    sorted_dirs = sorted(pkg_dirs.items(), key=lambda kv: len(kv[1]), reverse=True)
    direct_ws: set[str] = set()
    standalone_hits: set[str] = set()

    for rel in changed_files:
        norm = rel.strip().removeprefix("./")
        if not norm:
            continue
        matched_standalone = False
        for sdir, out_key in STANDALONE_CRATES.items():
            if norm == sdir or norm.startswith(sdir + "/"):
                standalone_hits.add(out_key)
                matched_standalone = True
                break
        if matched_standalone:
            continue
        for pkg_name, pdir in sorted_dirs:
            if norm == pdir or norm.startswith(pdir + "/"):
                direct_ws.add(pkg_name)
                break

    closure: set[str] = set(direct_ws)
    queue: deque[str] = deque(direct_ws)
    while queue:
        cur = queue.popleft()
        for rdep in reverse_deps.get(cur, ()):
            if rdep not in closure:
                closure.add(rdep)
                queue.append(rdep)

    return False, closure, standalone_hits


def load_workspace_graph(repo_root: Path) -> tuple[dict[str, str], dict[str, set[str]]]:
    """Load ``(pkg_name -> rel_dir, dep_name -> set(reverse_dep_names))`` via cargo metadata."""
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version=1", "--no-deps"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    meta = json.loads(proc.stdout)
    ws_ids = set(meta.get("workspace_members", []))
    id_to_name: dict[str, str] = {}
    pkg_dirs: dict[str, str] = {}
    ws_names: set[str] = set()

    root_resolved = repo_root.resolve()
    for pkg in meta.get("packages", []):
        if pkg.get("id") not in ws_ids:
            continue
        name = pkg["name"]
        ws_names.add(name)
        id_to_name[pkg["id"]] = name
        manifest_dir = Path(pkg["manifest_path"]).resolve().parent
        rel = manifest_dir.relative_to(root_resolved).as_posix()
        pkg_dirs[name] = rel

    reverse_deps: dict[str, set[str]] = defaultdict(set)
    for pkg in meta.get("packages", []):
        if pkg.get("id") not in ws_ids:
            continue
        consumer = pkg["name"]
        for dep in pkg.get("dependencies", []):
            dep_name = dep.get("name")
            if dep_name in ws_names and dep_name != consumer:
                reverse_deps[dep_name].add(consumer)

    return pkg_dirs, reverse_deps


def build_outputs(
    full: bool,
    affected_ws: set[str],
    standalone_hits: set[str],
) -> dict[str, str]:
    """Format GitHub Actions step outputs for every Tier 2 job."""
    def pick(items: tuple[str, ...]) -> list[str]:
        return list(items) if full else [p for p in items if p in affected_ws]

    outputs: dict[str, str] = {
        "full": "true" if full else "false",
        "loom_packages": " ".join(pick(LOOM_PACKAGES)),
        "run_cve_loom": "true" if (full or "cve-proofs" in affected_ws) else "false",
        "miri_core_packages": " ".join(pick(MIRI_CORE_PACKAGES)),
        "miri_a_packages": " ".join(pick(MIRI_A_PACKAGES)),
        "miri_b_packages": " ".join(pick(MIRI_B_PACKAGES)),
    }
    for shard, pkgs in KANI_SHARDS.items():
        key = shard.replace("-", "_")
        outputs[f"kani_{key}"] = " ".join(pick(pkgs))
        outputs[f"kani_all_{key}"] = " ".join(pick(KANI_ALL_FEATURES[shard]))
    for out_key in STANDALONE_CRATES.values():
        outputs[out_key] = "true" if (full or out_key in standalone_hits) else "false"
    return outputs


def git_changed_files(repo_root: Path, base: str, head: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", f"{base}...{head}"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Select affected Elysia crates for CI.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--base", default="", help="Base git ref/SHA for pull_request diff.")
    parser.add_argument("--head", default="HEAD", help="Head git ref/SHA for pull_request diff.")
    parser.add_argument("--full", action="store_true", help="Force full-tree selection.")
    parser.add_argument("--github-output", type=Path, default=None)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    full = args.full or not args.base
    affected_ws: set[str] = set()
    standalone_hits: set[str] = set()

    if not full:
        try:
            changed = git_changed_files(repo_root, args.base, args.head)
            pkg_dirs, reverse_deps = load_workspace_graph(repo_root)
            full, affected_ws, standalone_hits = compute_reverse_closure(
                pkg_dirs, reverse_deps, changed
            )
            print(
                f"ci-affected-crates: changed={len(changed)} full={full} "
                f"ws_closure={len(affected_ws)} standalone={sorted(standalone_hits)}"
            )
        except Exception as exc:  # fail open to full matrix on any error
            print(f"ci-affected-crates: falling back to full matrix ({exc})", file=sys.stderr)
            full = True
            affected_ws = set()
            standalone_hits = set()
    else:
        print("ci-affected-crates: full=true (forced or non-PR event)")

    outputs = build_outputs(full, affected_ws, standalone_hits)
    out_path = args.github_output or (
        Path(os.environ["GITHUB_OUTPUT"]) if "GITHUB_OUTPUT" in os.environ else None
    )
    if out_path is not None:
        with out_path.open("a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")
    else:
        for k, v in outputs.items():
            print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
