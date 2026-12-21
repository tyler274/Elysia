<div align="center">

<img src="assets/logo-elysia.png" alt="Elysia kernel — Miss Pink Elf♪ emblem" width="240" />

# Elysia

**High-Assurance Async Rust OS Kernel**

[![Architecture](https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64%20%7C%20riscv64-f4a6c6?style=for-the-badge&labelColor=3d2142)](https://github.com/tyler274/Elysia)
[![Language](https://img.shields.io/badge/Rust-2024-c98cff?style=for-the-badge&labelColor=3d2142)](https://github.com/tyler274/Elysia)
[![License](https://img.shields.io/badge/license-MIT-f5d69b?style=for-the-badge&labelColor=3d2142)](LICENSE)

<sub>**Elysian Realm OS Stack:** [Elysian Realm](https://github.com/tyler274/elysian-realm) · [PhiLia093](https://github.com/tyler274/PhiLia093) · **Elysia** · [ElyLD](https://github.com/tyler274/ElyLD) · [ElyMalloc](https://github.com/tyler274/ElyMalloc) · [Public Roadmap](https://github.com/users/tyler274/projects/1)</sub>

</div>

**Elysia** is an asynchronous, Unix-like, Linux-compatible operating system kernel written in Rust. Forming the kernel core of the **Elysian Realm OS Stack**, it expands across `x86_64`, `AArch64`, and `RISC-V64` with full workstation and microVM bring-up, a pure-Rust OpenZFS core, hard real-time and INTEGRITY-style safety isolation, hardware virtualization, arithmetic tensor geometry scheduling bounds, and continuous formal verification.

> **Upstream Attribution:** `Elysia` is an independent standalone repository derived from [`hexagonal-sun/moss-kernel`](https://github.com/hexagonal-sun/moss-kernel) (Matthew Leach; previous fork archived read-only at [`tyler274/moss-kernel`](https://github.com/tyler274/moss-kernel)). Upstream commits are tracked weekly on branch `upstream/master`. All upstream MIT / Apache-2.0 copyright notices are preserved. The Miss Pink Elf♪ emblem is original fan-inspired artwork and not an official HoYoverse asset.

## Current Status — What Works Today

### Architectures & Boot

* **`x86_64`**
  * SMP APIC and TSC-Deadline timers, Firecracker PVH microVMs, and a UEFI PE32+ UKI stub (`uefi-stub`) for **PhiLia093** Secure Boot.
  * **223 Linux `x86_64` syscalls** dispatched via `SYSCALL`/`SYSRET`.
  * AMD Zen 5 CPU feature enablement behind `CPUID` with fallbacks (`SMAP`, `ERMS`/`FSRM` `copy_user`, `FSGSBASE`, `RDSEED`, `CLZERO`, `MOVDIR*`, `XSAVE`).
  * [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) kernel heap integration and native [`ElyLD`](https://github.com/tyler274/ElyLD) linking support.
* **`AArch64`**
  * Boots QEMU `virt` from EL2 to EL1 with SMP, GICv2/v3, PL011 UART, and firmware PSCI poweroff.
  * **200 Linux `aarch64` syscalls**.
  * Runs dynamically linked Arch/Alpine Linux userspace (`bash`, BusyBox, coreutils, `ps`, `top`, `strace`).
  * Early Qualcomm Snapdragon X (`X1E80100`) platform bring-up.
* **`RISC-V64`**
  * S-mode bring-up on QEMU `virt` with Sv39 `W^X` paging, OpenSBI HSM SMP, and U-mode PID 1 (`crates/libkernel-riscv64`, `crates/moss-riscv64-virt`).

### Async Core & 116-Crate Modular Workspace

* Non-trivial syscalls are written as Rust `async` functions; spinlocks cannot be held across `.await` points, and `.interruptable()` lets signals cleanly interrupt pending waits.
* **116 modular crates** under [`crates/`](crates/) (alongside the root kernel, `libkernel` facade, `uefi-stub`, and `usertest`), organized across core/arch/memory/VFS, filesystems (`ext4`, `fat32`, `squashfs`, `tmpfs`, `overlayfs`, `procfs`, `sysfs`, `cgroup2`, `devfs`, `anon`), pure-Rust ZFS, networking/RDMA, storage/PCIe/USB/media/wireless drivers, graphics/DRM (`drm`, `drm-amd`, `drm-intel`, `drm-msm`), container sandboxing/leases (`oci-sandbox`, `zfs-container-lease`, `eac-lockdown`), virtualization/VBS/eBPF (`vmm-nested-multi`, `cve-proofs`), real-time and asymmetric scheduling, arithmetic tensor geometry bounds, compressed RAM (`zswap`), and time-travel debugging.
* [`crates/elysia`](crates/elysia/) defines the `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency kernel identity and boot contract crate (`0.1.0-alpha.1`).
* Legacy `libkernel-*` and `moss-*` directory prefixes are being consolidated into a domain-grouped Elysia workspace layout (`crates/{core,sched,fs,zfs,net,drivers,security,virt}/`) in an upcoming release track.

### Scheduling, Arithmetic Tensor Geometry & Power Management

* Multi-class scheduler supporting `SCHED_DEADLINE` (EDF/CBS), `SCHED_FIFO`/`SCHED_RR`, and EEVDF, paired with Priority-Inheritance locks (`PiMutex` / `FUTEX_LOCK_PI`).
* Asymmetric multicore scheduling (`libkernel-asym-sched`) and firmware-assisted CPU frequency/governor cores (`libkernel-cpufreq-{amd,intel,arm,rv}` for AMD CPPC, Intel HWP, ARM SCMI/PSCI, and RISC-V).
* **Arithmetic Tensor Geometry (ATG)** bounds (`crates/atg-sched`, `crates/libkernel-atg`, `crates/moss-atg-cyrene-sim`, Lean 4 certificate [`formal/lean/AtgCyreneCertificate.lean`](formal/lean/AtgCyreneCertificate.lean)): `TwoErrorBound`, CAT(0) geometry, and `GF(2)` cut-rank bounds for NUMA/CCD/cache placement and RAIDZ parity.

### Memory, Compressed RAM, Virtualization & Security

* Full MMU, VMA tree, Copy-on-Write (`CoW`), shared anonymous `mmap`, `mseal(2)` permanent VMA sealing, `userfaultfd(2)`, `ElyMalloc` `ArenaQuota` partition caps, and pure-Rust `libkernel-zswap` compressed swap/reclaim core.
* `AMD-V SVM` + `NPT` + nested SVM (`/dev/kvm`, `libkernel-nested-svm`), `AMD-Vi` IOMMU per-VM DMA domain binding with revoke-before-free teardown (`libkernel-iommu`), Hypervisor-enforced Core Isolation / VBS (`libkernel-vbs`: `VTL0`/`VTL1`, `HVCI`, Key Guard), and Capsicum-sandboxed one-process-per-VM bhyve VMM (`crates/moss-bhyve`).
* `Landlock` rename-safe filesystem enforcement, Capsicum capability mode and FD rights, `seccomp-bpf`, and in-kernel eBPF verifier + JIT (`libkernel-bpf`, `libkernel-bpf-jit`).
* INTEGRITY-style separation partitions with capability ACLs, Health Monitor telemetry (`/proc/kdebug`), L3 CAT mask tracking (fail-closed on unenforceable masks), and pure-safe 2oo3/TMR/Byzantine voting (`libkernel-ftmr`).
* Opt-in, fail-closed-by-default segfault recovery (`fixup_exception`, `copy_user`, MMIO probes, `RecoveryBudget`, monotone quarantine latch, and `crates/moss-recover`).

### Pure-Rust ZFS & Storage

* VFS with `ext4`, `fat32`, `squashfs`, `tmpfs`, `overlayfs`, `procfs`, `sysfs`, `cgroup2`, `devfs`, `pidfs`, NVMe (`libkernel-nvme`, `libkernel-nvme-core`), `dm-crypt` (`libkernel-dm-crypt`), and `virtio-blk`.
* Pure-Rust OpenZFS core (`crates/moss-zfs`, `crates/moss-zfs-simd`, `crates/moss-zfs-ioctl`, `crates/moss-zfs-cli`): read-write encrypted datasets (`aes-256-gcm` `/dev/zfs` key delivery with OpenZFS round-trip interop), read-write `RAIDZ1`/`RAIDZ2` pools, feature-flag compatibility testing, and ongoing upstream ZTS conformance work.

### Graphics, Networking, Compatibility & Time-Travel Debugging

* `virtio-gpu` / DRM GEM with PRIME `dma-buf` export and import.
* NVIDIA GSP-RM message-queue framing and typed post-`INIT_DONE` RPC layer paired with the LinuxKPI / NVIDIA shim crates (`libkernel-linuxkpi`, `crates/moss-nv-shim`).
* Networking and RDMA: Unix/netlink/firewall/WireGuard/RTL8126/Wi-Fi cores (`libkernel-net-{fw,wg,unix,msg,sockopt}`, `libkernel-rtl8126`, `libkernel-wireless`) and `/dev/infiniband/uverbs0` legacy write ABI backed by the verified RDMA resource DAG and DMA-pin model (`libkernel-rdma`).
* Cross-OS and debugging: `/dev/ntsync` NT synchronization primitives (`libkernel-ntsync`), Mach-O loader (`libkernel-macho`), PMU/perf tracing (`libkernel-perf`), and reversible time-travel debugging (`libkernel-ttd`, `crates/moss-ttd`).

### Formal Verification & Proof-Carrying CI

Monotonic CI ratchets ([`formal/proof-ratchet.json`](formal/proof-ratchet.json) and [`formal/tcb-ratchet.json`](formal/tcb-ratchet.json)) track verification coverage and enforce zero unjustified escapes:

* **417 Verus SMT proof functions** across 65 files in [`formal/verus/`](formal/verus/)
* **726 Kani CBMC harnesses**
* **57 Loom DPOR concurrency tests**
* **1,513 Miri Tree Borrows tests** (+ **24 doctests**)
* **Lean 4** ATG formal certificate ([`formal/lean/AtgCyreneCertificate.lean`](formal/lean/AtgCyreneCertificate.lean))
* **TCB `unsafe` safety ratchet:** **94.0% `#![forbid(unsafe_code)]` crate share** (110/117 crates, target 88%) and **72.1% LOC share** enforced automatically in CI.

## Target Hardware Matrix & Active Roadmap

### Reference Hardware Matrix

| Target | CPU / Platform | Graphics & Key Peripherals |
| --- | --- | --- |
| **Cyrene** (primary workstation) | AMD Ryzen 9 9950X3D (Zen 5) | NVIDIA RTX 5090, Realtek RTL8126 5GbE, MediaTek MT7925 Wi-Fi 7, Focusrite Scarlett 4i4 Gen 4, encrypted OpenZFS pools |
| **ThinkPad P16 Gen 2** (`21FA002TUS`) | 13th-Gen Intel Core | NVIDIA workstation GPU, HiDPI panel |
| **Surface Pro 11** (`X1E80100`) | Qualcomm Snapdragon X Elite (12-core ARM64) | Adreno GPU, ARM64 UEFI / ACPI / DT bring-up |

### Active Roadmap Tracks

* **Workspace & Releases:** Consolidate into the domain-grouped Elysia workspace layout with automated `crates.io` Trusted Publishing releases (SemVer) for `elysia`.
* **Bare-Metal Bring-Up & Drivers:** Complete live hardware oracle validation across the 3-device matrix — RTX 5090 GSP-RM + closed-source shim + NVMe/GPU P2P DMA, AMD/Intel/Qualcomm GPUs via Vulkan/`wgpu`, full xHCI/USB4/HID/audio, RTL8126 5GbE, and MT7925 Wi-Fi 7.
* **OpenZFS & Sandboxed Containers:** Drive OpenZFS ZTS conformance to 100%, expand CI scratch-pool torture and non-destructive dual-boot pool verification, and ship ZFS-backed rootless OCI container sandboxing.
* **Deep Exploit Mitigations & Virtualization:** `ElyLD` FG-KASLR/KARL, `pinsyscalls`/`XOM`, Rust `kcfi` + Zen 5 `CET SHSTK`, `HVCI` + AMD `GMET` + `VTL1` Key Guard, `AMD SKINIT` DRTM, and verified nested virtualization parity across hypervisors.
* **Userspace, AI & Ecosystem Parity:** `elysian-relibc` + `ElyMalloc` unified allocator, multi-distro drop-in compatibility, CUDA SDK and local LLM/TTS inference parity, browser/Electron and cross-OS compatibility oracles, and complete architecture documentation in *The Design and Implementation of the Elysian Realm Operating System - As I've Written* (in [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm)).

## Building, Running & Verifying

Use the reproducible Nix dev shell (`nix develop`) and `just` recipes from [`Justfile`](Justfile):

```bash
# Enter the dev shell (provides pinned Rust, QEMU, tools)
nix develop

# Bare-metal kernel builds
just build-x86_64            # x86_64 kernel (rust-lld)
just build-x86_64-elyld      # x86_64 kernel linked with ElyLD
just build-uefi-x86_64       # Self-contained PE32+ UKI
just build-arm64             # AArch64 kernel

# Fast edit-check & tests
just check-fast              # Workspace check using parallel frontend
just test-unit               # Host unit tests for libkernel workspace crates
just verify-kani             # Tier 2 Kani formal verification proofs
just ci-tier0                # fmt, clippy (all targets), unit tests & links

# Create rootfs image and boot AArch64 in QEMU
just create-image
just run
```

## Governance & Contributing

See [`GOVERNANCE.md`](GOVERNANCE.md) and the [Public Roadmap (Project #1)](https://github.com/users/tyler274/projects/1).

* All changes land through pull requests against `master`.
* Every non-merge commit must include a DCO 1.1 `Signed-off-by: Name <email>` trailer (`git commit -s`).
* Default-branch rulesets enforce cryptographic commit signatures (`required_signatures`).
* Pull requests follow the canonical 6-section format (`## Traceability`, `## Summary`, `## Verification`, `## Unverified`, `## Impact`, `## Safety`) referencing `DAB-<n>` and the corresponding public GitHub issue.

## License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for details:
Copyright 2025 Matthew Leach, Copyright 2026 Tyler Port.
