# M10 Elysia Kernel Rename Plan (`DAB-640` / `M10a`)

Complete 1-to-1 migration plan renaming `Moss` and `libkernel-*` to **Elysia**
while preserving git remote URLs (`https://github.com/tyler274/moss-kernel.git`)
and historical `CHANGELOG.md` entries.

Generated deterministically from `Cargo.toml` (97 workspace members)
and standalone crates under `crates/` (6 crates): **103 total crates**
(101 renamed, 2 unchanged, 9 in the `fs-*` pilot).

## Naming Rules

1. `crates/libkernel-core` -> `crates/elysia-core` (`elysia_core`).
2. `libkernel` -> `crates/elysia-lib` (`elysia_lib`).
3. `moss-macros` -> `elysia-macros` (`elysia_macros`).
4. `crates/libkernel-fs-*` -> `crates/fs-*` (pilot phase `--pilot-fs-only`).
5. `crates/libkernel-*` -> `crates/*` (drop `libkernel-` prefix).
6. `crates/moss-*` -> `crates/elysia-*`.
7. All new Wave 21+ crates omit `libkernel-` and `moss-` from day one.
8. Git remote URLs (`github.com/tyler274/moss-kernel`) and historical `CHANGELOG.md` files are allowlisted and untouched.

## Complete Crate Rename Map (103 crates)

| Old Path | Old Package | New Path | New Package | Scope | Phase |
| --- | --- | --- | --- | --- | --- |
| `crates/elysia` | `elysia` | `crates/elysia` | `elysia` | Workspace | Unchanged |
| `crates/libkernel-arch` | `libkernel-arch` | `crates/arch` | `arch` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-asym-sched` | `libkernel-asym-sched` | `crates/asym-sched` | `asym-sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-bpf` | `libkernel-bpf` | `crates/bpf` | `bpf` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-bpf-jit` | `libkernel-bpf-jit` | `crates/bpf-jit` | `bpf-jit` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-caps` | `libkernel-caps` | `crates/caps` | `caps` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-clone` | `libkernel-clone` | `crates/clone` | `clone` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-copy-range` | `libkernel-copy-range` | `crates/copy-range` | `copy-range` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-core` | `libkernel-core` | `crates/elysia-core` | `elysia-core` | Workspace | M10c-core (`elysia-core`) |
| `crates/libkernel-cpu` | `libkernel-cpu` | `crates/cpu` | `cpu` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-cpufreq-arm` | `libkernel-cpufreq-arm` | `crates/cpufreq-arm` | `cpufreq-arm` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-dm-crypt` | `libkernel-dm-crypt` | `crates/dm-crypt` | `dm-crypt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-epoll` | `libkernel-epoll` | `crates/epoll` | `epoll` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-exit-state` | `libkernel-exit-state` | `crates/exit-state` | `exit-state` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-fd-table` | `libkernel-fd-table` | `crates/fd-table` | `fd-table` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-flock` | `libkernel-flock` | `crates/flock` | `flock` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-fs-anon` | `libkernel-fs-anon` | `crates/fs-anon` | `fs-anon` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-cgroup` | `libkernel-fs-cgroup` | `crates/fs-cgroup` | `fs-cgroup` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-dev` | `libkernel-fs-dev` | `crates/fs-dev` | `fs-dev` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-ext4` | `libkernel-fs-ext4` | `crates/fs-ext4` | `fs-ext4` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-fat32` | `libkernel-fs-fat32` | `crates/fs-fat32` | `fs-fat32` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-overlay` | `libkernel-fs-overlay` | `crates/fs-overlay` | `fs-overlay` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-squashfs` | `libkernel-fs-squashfs` | `crates/fs-squashfs` | `fs-squashfs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-sys` | `libkernel-fs-sys` | `crates/fs-sys` | `fs-sys` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-tmpfs` | `libkernel-fs-tmpfs` | `crates/fs-tmpfs` | `fs-tmpfs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-ftmr` | `libkernel-ftmr` | `crates/ftmr` | `ftmr` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-futex` | `libkernel-futex` | `crates/futex` | `futex` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-inotify` | `libkernel-inotify` | `crates/inotify` | `inotify` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-input` | `libkernel-input` | `crates/input` | `input` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-iommu` | `libkernel-iommu` | `crates/iommu` | `iommu` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-iov` | `libkernel-iov` | `crates/iov` | `iov` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-irq-core` | `libkernel-irq-core` | `crates/irq-core` | `irq-core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-itimer` | `libkernel-itimer` | `crates/itimer` | `itimer` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-linuxkpi` | `libkernel-linuxkpi` | `crates/linuxkpi` | `linuxkpi` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-macho` | `libkernel-macho` | `crates/macho` | `macho` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-media` | `libkernel-media` | `crates/media` | `media` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-memory` | `libkernel-memory` | `crates/memory` | `memory` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-mount` | `libkernel-mount` | `crates/mount` | `mount` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-nested-svm` | `libkernel-nested-svm` | `crates/nested-svm` | `nested-svm` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-fw` | `libkernel-net-fw` | `crates/net-fw` | `net-fw` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-msg` | `libkernel-net-msg` | `crates/net-msg` | `net-msg` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-sockopt` | `libkernel-net-sockopt` | `crates/net-sockopt` | `net-sockopt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-unix` | `libkernel-net-unix` | `crates/net-unix` | `net-unix` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-wg` | `libkernel-net-wg` | `crates/net-wg` | `net-wg` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-ntsync` | `libkernel-ntsync` | `crates/ntsync` | `ntsync` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-nvme` | `libkernel-nvme` | `crates/nvme` | `nvme` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-nvme-core` | `libkernel-nvme-core` | `crates/nvme-core` | `nvme-core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-open-flags` | `libkernel-open-flags` | `crates/open-flags` | `open-flags` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-partition` | `libkernel-partition` | `crates/partition` | `partition` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-pci` | `libkernel-pci` | `crates/pci` | `pci` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-perf` | `libkernel-perf` | `crates/perf` | `perf` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-pipe` | `libkernel-pipe` | `crates/pipe` | `pipe` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-platform` | `libkernel-platform` | `crates/platform` | `platform` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-prctl` | `libkernel-prctl` | `crates/prctl` | `prctl` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc` | `libkernel-proc` | `crates/proc` | `proc` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc-dir` | `libkernel-proc-dir` | `crates/proc-dir` | `proc-dir` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc-fmt` | `libkernel-proc-fmt` | `crates/proc-fmt` | `proc-fmt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc-vm` | `libkernel-proc-vm` | `crates/proc-vm` | `proc-vm` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-ptrace` | `libkernel-ptrace` | `crates/ptrace` | `ptrace` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-pvclock` | `libkernel-pvclock` | `crates/pvclock` | `pvclock` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-rdma` | `libkernel-rdma` | `crates/rdma` | `rdma` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-riscv64` | `libkernel-riscv64` | `crates/riscv64` | `riscv64` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-rt` | `libkernel-rt` | `crates/rt` | `rt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-rtl8126` | `libkernel-rtl8126` | `crates/rtl8126` | `rtl8126` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-sched-policy` | `libkernel-sched-policy` | `crates/sched-policy` | `sched-policy` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-sched-state` | `libkernel-sched-state` | `crates/sched-state` | `sched-state` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-security` | `libkernel-security` | `crates/security` | `security` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-seek` | `libkernel-seek` | `crates/seek` | `seek` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-socket-desc` | `libkernel-socket-desc` | `crates/socket-desc` | `socket-desc` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-stat` | `libkernel-stat` | `crates/stat` | `stat` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-stat-abi` | `libkernel-stat-abi` | `crates/stat-abi` | `stat-abi` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-statfs-abi` | `libkernel-statfs-abi` | `crates/statfs-abi` | `statfs-abi` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-sync` | `libkernel-sync` | `crates/sync` | `sync` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-timerfd` | `libkernel-timerfd` | `crates/timerfd` | `timerfd` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-ttd` | `libkernel-ttd` | `crates/ttd` | `ttd` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-tty` | `libkernel-tty` | `crates/tty` | `tty` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-usb` | `libkernel-usb` | `crates/usb` | `usb` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-userfaultfd` | `libkernel-userfaultfd` | `crates/userfaultfd` | `userfaultfd` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-uts` | `libkernel-uts` | `crates/uts` | `uts` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-vbs` | `libkernel-vbs` | `crates/vbs` | `vbs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-vfs` | `libkernel-vfs` | `crates/vfs` | `vfs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-vmm` | `libkernel-vmm` | `crates/vmm` | `vmm` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-wait` | `libkernel-wait` | `crates/wait` | `wait` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-wireless` | `libkernel-wireless` | `crates/wireless` | `wireless` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-xattr` | `libkernel-xattr` | `crates/xattr` | `xattr` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-zcp` | `libkernel-zcp` | `crates/zcp` | `zcp` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-zswap` | `libkernel-zswap` | `crates/zswap` | `zswap` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/moss-atg-cyrene-sim` | `moss-atg-cyrene-sim` | `crates/elysia-atg-cyrene-sim` | `elysia-atg-cyrene-sim` | Standalone | M10c-brand (`elysia-*`) |
| `crates/moss-bhyve` | `moss-bhyve` | `crates/elysia-bhyve` | `elysia-bhyve` | Workspace | M10c-brand (`elysia-*`) |
| `crates/moss-fw-tables` | `moss-fw-tables` | `crates/elysia-fw-tables` | `elysia-fw-tables` | Workspace | M10c-brand (`elysia-*`) |
| `crates/moss-nv-shim` | `moss-nv-shim` | `crates/elysia-nv-shim` | `elysia-nv-shim` | Workspace | M10c-brand (`elysia-*`) |
| `crates/moss-ostd` | `moss-ostd` | `crates/elysia-ostd` | `elysia-ostd` | Workspace | M10c-brand (`elysia-*`) |
| `crates/moss-recover` | `moss-recover` | `crates/elysia-recover` | `elysia-recover` | Workspace | M10c-brand (`elysia-*`) |
| `crates/moss-riscv64-virt` | `moss-riscv64-virt` | `crates/elysia-riscv64-virt` | `elysia-riscv64-virt` | Standalone | M10c-brand (`elysia-*`) |
| `crates/moss-ttd` | `moss-ttd` | `crates/elysia-ttd` | `elysia-ttd` | Workspace | M10c-brand (`elysia-*`) |
| `crates/moss-zfs` | `moss-zfs` | `crates/elysia-zfs` | `elysia-zfs` | Standalone | M10c-brand (`elysia-*`) |
| `crates/moss-zfs-cli` | `moss-zfs-cli` | `crates/elysia-zfs-cli` | `elysia-zfs-cli` | Standalone | M10c-brand (`elysia-*`) |
| `crates/moss-zfs-ioctl` | `moss-zfs-ioctl` | `crates/elysia-zfs-ioctl` | `elysia-zfs-ioctl` | Standalone | M10c-brand (`elysia-*`) |
| `crates/moss-zfs-simd` | `moss-zfs-simd` | `crates/elysia-zfs-simd` | `elysia-zfs-simd` | Standalone | M10c-brand (`elysia-*`) |
| `libkernel` | `libkernel` | `crates/elysia-lib` | `elysia-lib` | Workspace | M10c-core (`elysia-lib`) |
| `moss-macros` | `moss-macros` | `elysia-macros` | `elysia-macros` | Workspace | M10c-brand (`elysia-*`) |
| `uefi-stub` | `moss-uefi` | `uefi-stub` | `elysia-uefi` | Workspace | M10c-brand (`elysia-*`) |
| `usertest` | `usertest` | `usertest` | `usertest` | Workspace | Unchanged |

## Non-Crate Surface Sweep (`M10d`)

| Area | Old Identifier / Path | Target | Notes |
| --- | --- | --- | --- |
| Kernel binary | `moss` (`Cargo.toml` `[[bin]]`) | `elysia` | Coordinate with `sprout`, `nixos`, and CI scripts. |
| Procfs | `/proc/moss*` | `/proc/elysia*` | Keep read-only compat symlinks tagged `legacy-moss-alias` for one release cycle. |
| Cmdline | `moss.*` kernel parameters | `elysia.*` | Accept `moss.*` with deprecation warning tagged `legacy-moss-alias`. |
| Formal proofs | `formal/verus/`, `formal/proof-ratchet.json`, `formal/tcb-ratchet.json` | Update crate names & paths atomically | Run `scripts/proof-ratchet.sh --update` only at end of each rename PR. |
| CI & scripts | `.github/workflows/ci.yml`, `scripts/tcb-unsafe-audit.sh`, `scripts/run-verus.sh` | Match new paths & crate names | Update together with `git mv` in the same PR. |
| Docs & PRs | `docs/`, `README.md`, `CONTRIBUTING.md` | `Elysia` branding | Preserve git remote URLs (`github.com/tyler274/moss-kernel`). |

## Execution Order

1. **`M10a` (this PR)**: Author plan, idempotent `scripts/rename-to-elysia.py`, and `scripts/check-no-moss-refs.sh`. Zero crate moves yet.
2. **`M10b` (non-kernel repos)**: Rebrand `sprout` and `nixos` (with backward-compatible aliases) and `elysian-realm`.
3. **`M10c` pilot**: Run `scripts/rename-to-elysia.py --dry-run --pilot-fs-only`, then `--apply --pilot-fs-only`, verify full CI + proof ratchets, merge.
4. **`M10c` full**: Run `scripts/rename-to-elysia.py --apply` in one clean batch for the remaining crates, update `formal/*-ratchet.json` & `.github/workflows/ci.yml`, verify CI green.
5. **`M10d` sweep**: Rename `src/`/`docs/`/procfs/cmdline strings, then enforce `scripts/check-no-moss-refs.sh` (strict mode, exit 0) in CI.

## Tooling

```sh
# Preview pilot (`crates/libkernel-fs-*` -> `crates/fs-*`)
python3 scripts/rename-to-elysia.py --dry-run --pilot-fs-only

# Preview full 103-crate map
python3 scripts/rename-to-elysia.py --dry-run

# Measure residual references without failing CI during M10 migration
./scripts/check-no-moss-refs.sh --report-only

# Enforce zero unallowlisted residual references after M10d
./scripts/check-no-moss-refs.sh
```
