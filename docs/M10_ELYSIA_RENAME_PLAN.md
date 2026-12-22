# M10 Elysia Kernel Rename Plan (`DAB-640` / `DAB-669`)

Complete 1-to-1 migration plan renaming `Elysia` and `libkernel-*` to **Elysia**
in standalone repository [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
(`https://github.com/tyler274/Elysia.git`), with an explicit domain-grouped
target layout (`crates/{core,sched,fs,zfs,net,drivers,security,virt}/`).

> **Upstream Attribution:** `Elysia` is derived from
> [`hexagonal-sun/elysia-kernel`](https://github.com/hexagonal-sun/elysia-kernel)
> (MIT / Apache-2.0 copyright notices preserved; previous fork archived read-only
> at [`tyler274/elysia-kernel`](https://github.com/tyler274/elysia-kernel)).
> Historical `CHANGELOG.md` entries and both upstream attribution URLs are
> allowlisted and preserved by `scripts/rename-to-elysia.py` and
> `scripts/check-no-moss-refs.sh`.

Generated deterministically from `Cargo.toml` (111 workspace members:
107 under `crates/` + 4 top-level) and 9 standalone
crates under `crates/`: **116 crates under `crates/`**
(**120 total** workspace + standalone crates, 106 changed in flat
mode, 119 changed in `--domain-grouped` mode, 9 in the `fs-*` pilot).

## Naming Rules

1. `crates/libkernel-core` -> `elysia-core` (`elysia_core`).
2. `libkernel` -> `elysia-lib` (`elysia_lib`, moved into `crates/elysia-lib` in flat mode or `crates/core/elysia-lib` in `--domain-grouped` mode).
3. `elysia-macros` -> `elysia-macros` (`elysia_macros`, remains at repository root).
4. `uefi-stub` -> package `elysia-uefi` (directory remains `uefi-stub`).
5. `crates/libkernel-fs-*` -> `fs-*` (pilot phase `--pilot-fs-only`; `crates/fs/fs-*` with `--domain-grouped`).
6. `crates/libkernel-*` -> drop `libkernel-` prefix.
7. `crates/elysia-*` -> `elysia-*`.
8. All new Wave 21+ crates omit `libkernel-` and `elysia-` from day one; in `--domain-grouped` mode they move into their domain group with unchanged package names.
9. Attribution URLs (`github.com/hexagonal-sun/elysia-kernel`, `github.com/tyler274/elysia-kernel`) and historical `CHANGELOG.md` files are allowlisted and untouched.

## Domain Groups (`--domain-grouped`)

The domain-grouped layout places all 116 crates under `crates/` plus top-level
`libkernel` (`crates/core/elysia-lib`) into 8 top-level domain directories
under `crates/`. Package names and Rust crate identifiers are identical between
flat and domain-grouped modes. Top-level `elysia-macros`, `uefi-stub`, and
`usertest` stay at the repository root.

| Domain | Directory | Crates (`crates/` + top-level) | Responsibility |
| --- | --- | --- | --- |
| `core` | `crates/core/` | 36 (35 + `libkernel`) | Kernel entry crate, arch/paging, memory, sync, process/syscall primitives, debugging, recovery, firmware tables, and audited hardware-unsafe `ostd`. |
| `sched` | `crates/sched/` | 13 | Scheduling policy/state, RT time partitions, ATG geometry, asymmetric arbitration, and cpufreq/DVFS governors. |
| `fs` | `crates/fs/` | 23 | VFS, concrete and virtual filesystems (including the 9-crate `fs-*` pilot), mount/file/stat/pipe/flock/inotify helpers, `dm-crypt`, and `storage-proto`. |
| `zfs` | `crates/zfs/` | 6 | OpenZFS on-disk structures, ioctl/send-stream ABI, CLI, SIMD acceleration, ZFS Channel Programs, and delegated container leases. |
| `net` | `crates/net/` | 9 | Socket descriptors/options, `AF_UNIX`, `SCM_RIGHTS`, nftables firewall, WireGuard, RDMA, RTL8126 NIC, and wireless/Bluetooth primitives. |
| `drivers` | `crates/drivers/` | 16 | PCIe, NVMe, USB/xHCI, DRM/GPU core and vendor models, media (UAC/HDA/UVC), input, IOMMU, tty, platform hwmon, LinuxKPI, and `dmabuf-nvme`. |
| `security` | `crates/security/` | 7 | Capabilities, exploit mitigations, eBPF verifier/JIT, EAC lockdown, OCI sandbox, and CVE/advisory proof models. |
| `virt` | `crates/virt/` | 7 | Hypervisor/VMM primitives, nested SVM, multi-arch nested virtualization, VBS/VSM, pvclock, userspace `elysia-bhyve`, and `riscv64-virt`. |

## Complete Crate Rename Map (116 under `crates/` + 4 top-level = 120 total)

| Old Path | Old Package | New Package | Flat Path | Domain-Grouped Path | Domain | Scope | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crates/atg-sched` | `atg-sched` | `atg-sched` | `crates/atg-sched` | `crates/sched/atg-sched` | `sched` | Standalone | M10c-group (move only) |
| `crates/cve-proofs` | `cve-proofs` | `cve-proofs` | `crates/cve-proofs` | `crates/security/cve-proofs` | `security` | Workspace | M10c-group (move only) |
| `crates/dmabuf-nvme` | `dmabuf-nvme` | `dmabuf-nvme` | `crates/dmabuf-nvme` | `crates/drivers/dmabuf-nvme` | `drivers` | Standalone | M10c-group (move only) |
| `crates/drm` | `drm` | `drm` | `crates/drm` | `crates/drivers/drm` | `drivers` | Workspace | M10c-group (move only) |
| `crates/drm-amd` | `drm-amd` | `drm-amd` | `crates/drm-amd` | `crates/drivers/drm-amd` | `drivers` | Workspace | M10c-group (move only) |
| `crates/drm-intel` | `drm-intel` | `drm-intel` | `crates/drm-intel` | `crates/drivers/drm-intel` | `drivers` | Workspace | M10c-group (move only) |
| `crates/drm-msm` | `drm-msm` | `drm-msm` | `crates/drm-msm` | `crates/drivers/drm-msm` | `drivers` | Workspace | M10c-group (move only) |
| `crates/eac-lockdown` | `eac-lockdown` | `eac-lockdown` | `crates/eac-lockdown` | `crates/security/eac-lockdown` | `security` | Workspace | M10c-group (move only) |
| `crates/elysia` | `elysia` | `elysia` | `crates/elysia` | `crates/core/elysia` | `core` | Workspace | M10c-group (move only) |
| `crates/libkernel-arch` | `libkernel-arch` | `arch` | `crates/arch` | `crates/core/arch` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-asym-sched` | `libkernel-asym-sched` | `asym-sched` | `crates/asym-sched` | `crates/sched/asym-sched` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-atg` | `libkernel-atg` | `atg` | `crates/atg` | `crates/sched/atg` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-bpf` | `libkernel-bpf` | `bpf` | `crates/bpf` | `crates/security/bpf` | `security` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-bpf-jit` | `libkernel-bpf-jit` | `bpf-jit` | `crates/bpf-jit` | `crates/security/bpf-jit` | `security` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-caps` | `libkernel-caps` | `caps` | `crates/caps` | `crates/security/caps` | `security` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-clone` | `libkernel-clone` | `clone` | `crates/clone` | `crates/core/clone` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-copy-range` | `libkernel-copy-range` | `copy-range` | `crates/copy-range` | `crates/fs/copy-range` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-core` | `libkernel-core` | `elysia-core` | `crates/elysia-core` | `crates/core/elysia-core` | `core` | Workspace | M10c-core (`elysia-core`) |
| `crates/libkernel-cpu` | `libkernel-cpu` | `cpu` | `crates/cpu` | `crates/core/cpu` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-cpufreq` | `libkernel-cpufreq` | `cpufreq` | `crates/cpufreq` | `crates/sched/cpufreq` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-cpufreq-amd` | `libkernel-cpufreq-amd` | `cpufreq-amd` | `crates/cpufreq-amd` | `crates/sched/cpufreq-amd` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-cpufreq-arm` | `libkernel-cpufreq-arm` | `cpufreq-arm` | `crates/cpufreq-arm` | `crates/sched/cpufreq-arm` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-cpufreq-intel` | `libkernel-cpufreq-intel` | `cpufreq-intel` | `crates/cpufreq-intel` | `crates/sched/cpufreq-intel` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-cpufreq-rv` | `libkernel-cpufreq-rv` | `cpufreq-rv` | `crates/cpufreq-rv` | `crates/sched/cpufreq-rv` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-dm-crypt` | `libkernel-dm-crypt` | `dm-crypt` | `crates/dm-crypt` | `crates/fs/dm-crypt` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-epoll` | `libkernel-epoll` | `epoll` | `crates/epoll` | `crates/core/epoll` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-exit-state` | `libkernel-exit-state` | `exit-state` | `crates/exit-state` | `crates/core/exit-state` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-fd-table` | `libkernel-fd-table` | `fd-table` | `crates/fd-table` | `crates/core/fd-table` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-flock` | `libkernel-flock` | `flock` | `crates/flock` | `crates/fs/flock` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-fs-anon` | `libkernel-fs-anon` | `fs-anon` | `crates/fs-anon` | `crates/fs/fs-anon` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-cgroup` | `libkernel-fs-cgroup` | `fs-cgroup` | `crates/fs-cgroup` | `crates/fs/fs-cgroup` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-dev` | `libkernel-fs-dev` | `fs-dev` | `crates/fs-dev` | `crates/fs/fs-dev` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-ext4` | `libkernel-fs-ext4` | `fs-ext4` | `crates/fs-ext4` | `crates/fs/fs-ext4` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-fat32` | `libkernel-fs-fat32` | `fs-fat32` | `crates/fs-fat32` | `crates/fs/fs-fat32` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-overlay` | `libkernel-fs-overlay` | `fs-overlay` | `crates/fs-overlay` | `crates/fs/fs-overlay` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-squashfs` | `libkernel-fs-squashfs` | `fs-squashfs` | `crates/fs-squashfs` | `crates/fs/fs-squashfs` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-sys` | `libkernel-fs-sys` | `fs-sys` | `crates/fs-sys` | `crates/fs/fs-sys` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-fs-tmpfs` | `libkernel-fs-tmpfs` | `fs-tmpfs` | `crates/fs-tmpfs` | `crates/fs/fs-tmpfs` | `fs` | Workspace | M10c-pilot (`fs-*`) |
| `crates/libkernel-ftmr` | `libkernel-ftmr` | `ftmr` | `crates/ftmr` | `crates/core/ftmr` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-futex` | `libkernel-futex` | `futex` | `crates/futex` | `crates/core/futex` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-inotify` | `libkernel-inotify` | `inotify` | `crates/inotify` | `crates/fs/inotify` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-input` | `libkernel-input` | `input` | `crates/input` | `crates/drivers/input` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-iommu` | `libkernel-iommu` | `iommu` | `crates/iommu` | `crates/drivers/iommu` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-iov` | `libkernel-iov` | `iov` | `crates/iov` | `crates/core/iov` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-irq-core` | `libkernel-irq-core` | `irq-core` | `crates/irq-core` | `crates/core/irq-core` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-itimer` | `libkernel-itimer` | `itimer` | `crates/itimer` | `crates/core/itimer` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-linuxkpi` | `libkernel-linuxkpi` | `linuxkpi` | `crates/linuxkpi` | `crates/drivers/linuxkpi` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-macho` | `libkernel-macho` | `macho` | `crates/macho` | `crates/core/macho` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-media` | `libkernel-media` | `media` | `crates/media` | `crates/drivers/media` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-memory` | `libkernel-memory` | `memory` | `crates/memory` | `crates/core/memory` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-mount` | `libkernel-mount` | `mount` | `crates/mount` | `crates/fs/mount` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-nested-svm` | `libkernel-nested-svm` | `nested-svm` | `crates/nested-svm` | `crates/virt/nested-svm` | `virt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-fw` | `libkernel-net-fw` | `net-fw` | `crates/net-fw` | `crates/net/net-fw` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-msg` | `libkernel-net-msg` | `net-msg` | `crates/net-msg` | `crates/net/net-msg` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-sockopt` | `libkernel-net-sockopt` | `net-sockopt` | `crates/net-sockopt` | `crates/net/net-sockopt` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-unix` | `libkernel-net-unix` | `net-unix` | `crates/net-unix` | `crates/net/net-unix` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-net-wg` | `libkernel-net-wg` | `net-wg` | `crates/net-wg` | `crates/net/net-wg` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-ntsync` | `libkernel-ntsync` | `ntsync` | `crates/ntsync` | `crates/core/ntsync` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-nvme` | `libkernel-nvme` | `nvme` | `crates/nvme` | `crates/drivers/nvme` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-nvme-core` | `libkernel-nvme-core` | `nvme-core` | `crates/nvme-core` | `crates/drivers/nvme-core` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-open-flags` | `libkernel-open-flags` | `open-flags` | `crates/open-flags` | `crates/fs/open-flags` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-partition` | `libkernel-partition` | `partition` | `crates/partition` | `crates/sched/partition` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-pci` | `libkernel-pci` | `pci` | `crates/pci` | `crates/drivers/pci` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-perf` | `libkernel-perf` | `perf` | `crates/perf` | `crates/core/perf` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-pipe` | `libkernel-pipe` | `pipe` | `crates/pipe` | `crates/fs/pipe` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-platform` | `libkernel-platform` | `platform` | `crates/platform` | `crates/drivers/platform` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-prctl` | `libkernel-prctl` | `prctl` | `crates/prctl` | `crates/core/prctl` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc` | `libkernel-proc` | `proc` | `crates/proc` | `crates/core/proc` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc-dir` | `libkernel-proc-dir` | `proc-dir` | `crates/proc-dir` | `crates/core/proc-dir` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc-fmt` | `libkernel-proc-fmt` | `proc-fmt` | `crates/proc-fmt` | `crates/core/proc-fmt` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-proc-vm` | `libkernel-proc-vm` | `proc-vm` | `crates/proc-vm` | `crates/core/proc-vm` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-ptrace` | `libkernel-ptrace` | `ptrace` | `crates/ptrace` | `crates/core/ptrace` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-pvclock` | `libkernel-pvclock` | `pvclock` | `crates/pvclock` | `crates/virt/pvclock` | `virt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-rdma` | `libkernel-rdma` | `rdma` | `crates/rdma` | `crates/net/rdma` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-riscv64` | `libkernel-riscv64` | `riscv64` | `crates/riscv64` | `crates/core/riscv64` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-rt` | `libkernel-rt` | `rt` | `crates/rt` | `crates/sched/rt` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-rtl8126` | `libkernel-rtl8126` | `rtl8126` | `crates/rtl8126` | `crates/net/rtl8126` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-sched-policy` | `libkernel-sched-policy` | `sched-policy` | `crates/sched-policy` | `crates/sched/sched-policy` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-sched-state` | `libkernel-sched-state` | `sched-state` | `crates/sched-state` | `crates/sched/sched-state` | `sched` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-security` | `libkernel-security` | `security` | `crates/security` | `crates/security/security` | `security` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-seek` | `libkernel-seek` | `seek` | `crates/seek` | `crates/fs/seek` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-socket-desc` | `libkernel-socket-desc` | `socket-desc` | `crates/socket-desc` | `crates/net/socket-desc` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-stat` | `libkernel-stat` | `stat` | `crates/stat` | `crates/fs/stat` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-stat-abi` | `libkernel-stat-abi` | `stat-abi` | `crates/stat-abi` | `crates/fs/stat-abi` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-statfs-abi` | `libkernel-statfs-abi` | `statfs-abi` | `crates/statfs-abi` | `crates/fs/statfs-abi` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-sync` | `libkernel-sync` | `sync` | `crates/sync` | `crates/core/sync` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-timerfd` | `libkernel-timerfd` | `timerfd` | `crates/timerfd` | `crates/core/timerfd` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-ttd` | `libkernel-ttd` | `ttd` | `crates/ttd` | `crates/core/ttd` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-tty` | `libkernel-tty` | `tty` | `crates/tty` | `crates/drivers/tty` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-usb` | `libkernel-usb` | `usb` | `crates/usb` | `crates/drivers/usb` | `drivers` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-userfaultfd` | `libkernel-userfaultfd` | `userfaultfd` | `crates/userfaultfd` | `crates/core/userfaultfd` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-uts` | `libkernel-uts` | `uts` | `crates/uts` | `crates/core/uts` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-vbs` | `libkernel-vbs` | `vbs` | `crates/vbs` | `crates/virt/vbs` | `virt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-vfs` | `libkernel-vfs` | `vfs` | `crates/vfs` | `crates/fs/vfs` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-vmm` | `libkernel-vmm` | `vmm` | `crates/vmm` | `crates/virt/vmm` | `virt` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-wait` | `libkernel-wait` | `wait` | `crates/wait` | `crates/core/wait` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-wireless` | `libkernel-wireless` | `wireless` | `crates/wireless` | `crates/net/wireless` | `net` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-xattr` | `libkernel-xattr` | `xattr` | `crates/xattr` | `crates/fs/xattr` | `fs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-zcp` | `libkernel-zcp` | `zcp` | `crates/zcp` | `crates/zfs/zcp` | `zfs` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/libkernel-zswap` | `libkernel-zswap` | `zswap` | `crates/zswap` | `crates/core/zswap` | `core` | Workspace | M10c-bulk (drop `libkernel-`) |
| `crates/elysia-atg-cyrene-sim` | `elysia-atg-cyrene-sim` | `elysia-atg-cyrene-sim` | `crates/elysia-atg-cyrene-sim` | `crates/sched/elysia-atg-cyrene-sim` | `sched` | Standalone | M10c-brand (`elysia-*`) |
| `crates/elysia-bhyve` | `elysia-bhyve` | `elysia-bhyve` | `crates/elysia-bhyve` | `crates/virt/elysia-bhyve` | `virt` | Workspace | M10c-brand (`elysia-*`) |
| `crates/elysia-fw-tables` | `elysia-fw-tables` | `elysia-fw-tables` | `crates/elysia-fw-tables` | `crates/core/elysia-fw-tables` | `core` | Workspace | M10c-brand (`elysia-*`) |
| `crates/elysia-nv-shim` | `elysia-nv-shim` | `elysia-nv-shim` | `crates/elysia-nv-shim` | `crates/drivers/elysia-nv-shim` | `drivers` | Workspace | M10c-brand (`elysia-*`) |
| `crates/elysia-ostd` | `elysia-ostd` | `elysia-ostd` | `crates/elysia-ostd` | `crates/core/elysia-ostd` | `core` | Workspace | M10c-brand (`elysia-*`) |
| `crates/elysia-recover` | `elysia-recover` | `elysia-recover` | `crates/elysia-recover` | `crates/core/elysia-recover` | `core` | Workspace | M10c-brand (`elysia-*`) |
| `crates/elysia-riscv64-virt` | `elysia-riscv64-virt` | `elysia-riscv64-virt` | `crates/elysia-riscv64-virt` | `crates/virt/elysia-riscv64-virt` | `virt` | Standalone | M10c-brand (`elysia-*`) |
| `crates/elysia-ttd` | `elysia-ttd` | `elysia-ttd` | `crates/elysia-ttd` | `crates/core/elysia-ttd` | `core` | Workspace | M10c-brand (`elysia-*`) |
| `crates/elysia-zfs` | `elysia-zfs` | `elysia-zfs` | `crates/elysia-zfs` | `crates/zfs/elysia-zfs` | `zfs` | Standalone | M10c-brand (`elysia-*`) |
| `crates/elysia-zfs-cli` | `elysia-zfs-cli` | `elysia-zfs-cli` | `crates/elysia-zfs-cli` | `crates/zfs/elysia-zfs-cli` | `zfs` | Standalone | M10c-brand (`elysia-*`) |
| `crates/elysia-zfs-ioctl` | `elysia-zfs-ioctl` | `elysia-zfs-ioctl` | `crates/elysia-zfs-ioctl` | `crates/zfs/elysia-zfs-ioctl` | `zfs` | Standalone | M10c-brand (`elysia-*`) |
| `crates/elysia-zfs-simd` | `elysia-zfs-simd` | `elysia-zfs-simd` | `crates/elysia-zfs-simd` | `crates/zfs/elysia-zfs-simd` | `zfs` | Standalone | M10c-brand (`elysia-*`) |
| `crates/oci-sandbox` | `oci-sandbox` | `oci-sandbox` | `crates/oci-sandbox` | `crates/security/oci-sandbox` | `security` | Workspace | M10c-group (move only) |
| `crates/storage-proto` | `storage-proto` | `storage-proto` | `crates/storage-proto` | `crates/fs/storage-proto` | `fs` | Standalone | M10c-group (move only) |
| `crates/vmm-nested-multi` | `vmm-nested-multi` | `vmm-nested-multi` | `crates/vmm-nested-multi` | `crates/virt/vmm-nested-multi` | `virt` | Workspace | M10c-group (move only) |
| `crates/zfs-container-lease` | `zfs-container-lease` | `zfs-container-lease` | `crates/zfs-container-lease` | `crates/zfs/zfs-container-lease` | `zfs` | Workspace | M10c-group (move only) |
| `libkernel` | `libkernel` | `elysia-lib` | `crates/elysia-lib` | `crates/core/elysia-lib` | `core` | Workspace | M10c-core (`elysia-lib`) |
| `elysia-macros` | `elysia-macros` | `elysia-macros` | `elysia-macros` | `elysia-macros` | — | Workspace | M10c-brand (`elysia-*`) |
| `uefi-stub` | `elysia-uefi` | `elysia-uefi` | `uefi-stub` | `uefi-stub` | — | Workspace | M10c-brand (`elysia-*`) |
| `usertest` | `usertest` | `usertest` | `usertest` | `usertest` | — | Workspace | Unchanged |

## Non-Crate Surface Sweep (`M10d`)

| Area | Old Identifier / Path | Target | Notes |
| --- | --- | --- | --- |
| Kernel binary | `elysia` (`Cargo.toml` `[[bin]]`) | `elysia` | Coordinate with `PhiLia093`, `nixos`, and CI scripts. |
| Procfs | `/proc/elysia*` | `/proc/elysia*` | Keep read-only compat symlinks tagged `legacy-elysia-alias` for one release cycle. |
| Cmdline | `elysia.*` kernel parameters | `elysia.*` | Accept `elysia.*` with deprecation warning tagged `legacy-elysia-alias`. |
| Formal proofs | `formal/verus/`, `formal/proof-ratchet.json`, `formal/tcb-ratchet.json` | Update crate names & paths atomically | Run `scripts/proof-ratchet.sh --update` only at end of each rename PR. |
| CI & scripts | `.github/workflows/ci.yml`, `scripts/tcb-unsafe-audit.sh`, `scripts/run-verus.sh` | Match new paths & crate names | Update together with `git mv` in the same PR. |
| Docs & PRs | `docs/`, `README.md`, `CONTRIBUTING.md` | `Elysia` branding (`tyler274/Elysia`) | Preserve upstream MIT attribution URLs (`hexagonal-sun/elysia-kernel` and archived `tyler274/elysia-kernel`). |

## Execution Order

1. **`M10a` (`Elysia#16`, merged)**: Author initial plan, idempotent `scripts/rename-to-elysia.py`, and `scripts/check-no-moss-refs.sh`. Zero crate moves.
2. **`M10b` (non-kernel repos)**: Rebrand `PhiLia093` (formerly `sprout`), `nixos` (with backward-compatible aliases), and `elysian-realm`.
3. **`24C-1` (`Elysia#24`, merged)**: Wire all Wave 21/22 crates in `.github/workflows/ci.yml` and lock `formal/{proof,tcb}-ratchet.json`.
4. **`24C-2a` (`Elysia#25`, merged)**: Refresh this plan to 116 crates under `crates/` (120 total) and standalone `tyler274/Elysia` URLs; add `--domain-grouped` mode and depth-aware `Cargo.toml` `path =` rewriting to `scripts/rename-to-elysia.py`. Zero crate moves.
5. **`24C-2b` pilot (`Elysia#26`, merged)**: Moved the 9 `libkernel-fs-*` crates into `crates/fs/fs-*` and updated 1-level `crates/*` scanner scripts (`tcb-unsafe-audit.sh`, `proof-ratchet.sh`, `tcb-coverage-report.sh`).
6. **`24C-2c` batch 1 (`Elysia#27`, merged)**: Moved 47 crates across `fs,zfs,sched,security,virt` (incl. 8 standalone workspaces); added `PRESERVED_PATHS = ("crates/elysia",)` (crates.io Trusted Publishing `#47364`), `PRESERVED_PKGS = ("elysia-zfs",)` (`PhiLia093` git dep), and `--domains`.
7. **`24C-2d` final (this PR)**: Moved the remaining 62 crates across `net,drivers,core` (incl. `libkernel` -> `crates/core/elysia-lib`, `elysia-macros` -> `elysia-macros`, `uefi-stub` pkg `elysia-uefi`); all 8 domain groups are now live (`0` crates remaining in `--dry-run --domain-grouped`).
8. **`M10d` sweep**: Rename remaining `src/`/`docs/`/procfs/cmdline strings, then enforce `scripts/check-no-moss-refs.sh` (strict mode, exit 0) in CI.

## Tooling

```sh
# Preview domain-grouped pilot (`crates/libkernel-fs-*` -> `crates/fs/fs-*`)
python3 scripts/rename-to-elysia.py --dry-run --pilot-fs-only --domain-grouped

# Preview flat pilot (`crates/libkernel-fs-*` -> `crates/fs-*`)
python3 scripts/rename-to-elysia.py --dry-run --pilot-fs-only

# Preview full domain-grouped map (116 crates under `crates/` + 3 top-level = 119 queued)
python3 scripts/rename-to-elysia.py --dry-run --domain-grouped

# Preview full flat map (106 crates queued)
python3 scripts/rename-to-elysia.py --dry-run

# Measure residual references without failing CI during M10 migration
./scripts/check-no-moss-refs.sh --report-only

# Enforce zero unallowlisted residual references after M10d
./scripts/check-no-moss-refs.sh
```
