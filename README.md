<div align="center">

<img src="assets/logo-elysia.png" alt="Elysia kernel - Miss Pink Elf♪ emblem" width="240" />

# Elysia

**High-Assurance Async Rust OS Kernel**

[![Architecture](https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64%20%7C%20riscv64-f4a6c6?style=for-the-badge&labelColor=3d2142)](https://github.com/tyler274/Elysia)
[![Language](https://img.shields.io/badge/Rust-2024-c98cff?style=for-the-badge&labelColor=3d2142)](https://github.com/tyler274/Elysia)
[![License](https://img.shields.io/badge/license-MIT-f5d69b?style=for-the-badge&labelColor=3d2142)](LICENSE)

<sub>**Elysian Realm OS Stack:** [Elysian Realm](https://github.com/tyler274/elysian-realm) · [PhiLia093](https://github.com/tyler274/PhiLia093) · **Elysia** · [ElyLD](https://github.com/tyler274/ElyLD) · [ElyMalloc](https://github.com/tyler274/ElyMalloc) · [Public Roadmap](https://github.com/users/tyler274/projects/1)</sub>

</div>

**Elysia** is an asynchronous, Unix-like, Linux-compatible operating system kernel written in Rust. Forming the kernel core of the **Elysian Realm OS Stack**, it expands across `x86_64`, `AArch64`, and `RISC-V64` with full workstation and microVM bring-up, a pure-Rust OpenZFS core, hard real-time and INTEGRITY-style safety isolation, hardware virtualization, arithmetic tensor geometry scheduling bounds, and continuous formal verification.

> **Upstream Attribution:** `Elysia` is an independent standalone repository derived from [`hexagonal-sun/moss-kernel`](https://github.com/hexagonal-sun/moss-kernel) (Matthew Leach). Upstream commits are tracked weekly on branch `upstream/master`. All upstream MIT / Apache-2.0 copyright notices are preserved. The Miss Pink Elf♪ emblem is original fan-inspired artwork and not an official HoYoverse asset.

## Current Status - What Works Today

### Architectures & Boot

* **`x86_64`**
  * SMP APIC and TSC-Deadline timers, Firecracker PVH microVMs, and a UEFI PE32+ UKI stub (`uefi-stub`) for **PhiLia093** Secure Boot.
  * **284 Linux `x86_64` syscall arms** (`0`..`464`, [`crates/kernel/src/arch/x86_64/exceptions/syscall.rs`](crates/kernel/src/arch/x86_64/exceptions/syscall.rs)) dispatched via `SYSCALL`/`SYSRET`, with a guarded synchronous fast path for `getpid`, `getppid`, `getpgrp`, `getpgid(0)`, `getsid(0)`, and `sched_getscheduler(0)`.
  * AMD Zen 5 CPU feature enablement behind `CPUID` with fallbacks (`SMAP`, `ERMS`/`FSRM` `copy_user`, `FSGSBASE`, `RDSEED`, `CLZERO`, `MOVDIR*`, `XSAVE`).
  * [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) kernel heap integration and native [`ElyLD`](https://github.com/tyler274/ElyLD) linking support.
* **`AArch64`**
  * Boots QEMU `virt` from EL2 to EL1 with SMP, GICv2/v3, PL011 UART, and firmware PSCI poweroff.
  * **238 Linux `aarch64` syscall arms** (`0x13`..`0x1d0`, [`crates/kernel/src/arch/arm64/exceptions/syscall.rs`](crates/kernel/src/arch/arm64/exceptions/syscall.rs)).
  * Runs dynamically linked Arch/Alpine Linux userspace (`bash`, BusyBox, coreutils, `ps`, `top`, `strace`).
  * Early Qualcomm Snapdragon X (`X1E80100`) platform bring-up.
* **`RISC-V64`**
  * S-mode bring-up on QEMU `virt` with Sv39 `W^X` paging, OpenSBI HSM SMP, and U-mode PID 1 (`crates/core/riscv64`, `crates/virt/elysia-riscv64-virt`).

### Async Core & Modular Workspace

* Non-trivial syscalls are written as Rust `async` functions; spinlocks cannot be held across `.await` points, and `.interruptable()` lets signals cleanly interrupt pending waits.
* **149 crate manifests** under [`crates/`](crates/) (`139` workspace members in [`Cargo.toml`](Cargo.toml)): `core` (`39`), `fs` (`31`), `drivers` (`29`), `sched` (`13`), `net` (`10`), `security` (`8`), `virt` (`7`), `zfs` (`7`), top-level `crates/{kernel,macros}` (`2`), `boot` (`1`), `tools` (`1`), and `verification` (`1`).
* [`crates/kernel/`](crates/kernel/) builds the canonical `elysia` kernel package (`0.1.0-alpha.4`); [`crates/zfs/elysia-zfs/`](crates/zfs/elysia-zfs/) builds the pure-Rust OpenZFS core.
* Thin kernel-facade boundary enforced by `formal/kernel-facade-ratchet.json` (`rs_files=346/346`, `total_lines=92,522/92,893`, `non_wiring_lines=73,794/74,030` post-`#434` DRM UAPI extraction, `atomic_refs=444/458`, `ordering_refs=536/544`).

### Scheduling, Arithmetic Tensor Geometry & Power Management

* Multi-class scheduler supporting `SCHED_DEADLINE` (EDF/CBS), `SCHED_FIFO`/`SCHED_RR`, and EEVDF, paired with Priority-Inheritance locks (`PiMutex` / `FUTEX_LOCK_PI`).
* Asymmetric multicore scheduling (`asym-sched`) and firmware-assisted CPU frequency/governor cores (`cpufreq-{amd,intel,arm,rv}` for AMD CPPC, Intel HWP, ARM SCMI/PSCI, and RISC-V).
* **Arithmetic Tensor Geometry (ATG)** bounds (`crates/sched/atg-sched`, `crates/sched/atg`, `crates/sched/elysia-atg-cyrene-sim`, Lean 4 certificate [`crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean`](crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean)): `TwoErrorBound`, CAT(0) geometry, and `GF(2)` cut-rank bounds for NUMA/CCD/cache placement and RAIDZ parity.

### Memory, Compressed RAM, Virtualization & Security

* Full MMU, VMA tree, Copy-on-Write (`CoW`), shared anonymous `mmap`, `mseal(2)` permanent VMA sealing, `userfaultfd(2)`, `ElyMalloc` `ArenaQuota` partition caps, and pure-Rust `zswap` compressed swap/reclaim core.
* `AMD-V SVM` + `NPT` + nested SVM (`/dev/kvm`, `nested-svm`), `AMD-Vi` IOMMU per-VM DMA domain binding with revoke-before-free teardown (`iommu`), Hypervisor-enforced Core Isolation / VBS (`vbs`: `VTL0`/`VTL1`, `HVCI`, Key Guard), and Capsicum-sandboxed one-process-per-VM bhyve VMM (`crates/virt/elysia-bhyve`).
* `Landlock` rename-safe filesystem enforcement, Capsicum capability mode and FD rights, `seccomp-bpf`, and in-kernel eBPF verifier + JIT (`bpf`, `bpf-jit`).
* INTEGRITY-style separation partitions with capability ACLs, Health Monitor telemetry (`/proc/kdebug`), L3 CAT mask tracking (fail-closed on unenforceable masks), and pure-safe 2oo3/TMR/Byzantine voting (`ftmr`).
* Opt-in, fail-closed-by-default segfault recovery (`fixup_exception`, `copy_user`, MMIO probes, `RecoveryBudget`, monotone quarantine latch, and `crates/core/elysia-recover`).

### Filesystems & Storage

* **Pure-Rust XFS v5** ([`crates/fs/fs-xfs`](crates/fs/fs-xfs/)): complete hardened v5 core (`11/11` decomposition PRs merged: `#395`, `#399`, `#401`, `#403`, `#420`, `#421`, `#425`, `#426`, `#427`, `#429`, `#430`, plus purple-team `RootVolume`/`DiskXfs` composition `#432` and deferred pinned-unlink reclaim / hardlink-preserving rename `#433`). Includes low-level format parsers, `btree`/`dir2`/`xattr` codecs, XLOG recovery, AG B+tree validator, ownership ledger & bounded `WriteBatch`, quota & realtime cores, `xfstests` KVM harness (`run-xfstests-kvm.py`), and standalone torture/chaos/perf suite.
* **Pure-Rust OpenZFS core** (`crates/zfs/elysia-zfs`, `crates/zfs/elysia-zfs-simd`, `crates/zfs/elysia-zfs-ioctl`, `crates/zfs/elysia-zfs-cli`): read-write encrypted datasets (`aes-256-gcm` `/dev/zfs` key delivery with OpenZFS round-trip interop), read-write `RAIDZ1`/`RAIDZ2` pools, feature-flag compatibility testing, and ongoing upstream ZTS conformance work.
* **Additional filesystems & block stack**: `ext4` (with `DentryCache`), `fat32`, `squashfs`, `tmpfs`, `overlayfs`, `procfs`, `sysfs`, `cgroup2`, `devfs`, `pidfs`, `f2fs` (staged), `bcachefs` (clean-room crate), NVMe (`nvme`, `nvme-core`), `dm-crypt`, and `virtio-blk`.

### Graphics, Networking, Compatibility & Time-Travel Debugging

* `virtio-gpu` / DRM GEM with PRIME `dma-buf` export and import.
* NVIDIA GSP-RM message-queue framing and typed post-`INIT_DONE` RPC layer paired with the LinuxKPI / NVIDIA shim crates (`linuxkpi`, `crates/drivers/elysia-nv-shim`).
* Networking and RDMA: Unix/netlink/firewall/WireGuard/RTL8126/Wi-Fi cores (`net-{fw,wg,unix,msg,sockopt}`, `rtl8126`, `wireless`) and `/dev/infiniband/uverbs0` legacy write ABI backed by the verified RDMA resource DAG and DMA-pin model (`rdma`).
* Cross-OS and debugging: `/dev/ntsync` NT synchronization primitives (`ntsync`), Mach-O loader (`macho`), PMU/perf tracing (`perf`), and reversible time-travel debugging (`ttd`, `crates/core/elysia-ttd`).

### Formal Verification & Proof-Carrying CI

Monotonic CI ratchets ([`formal/proof-ratchet.json`](formal/proof-ratchet.json), [`formal/tcb-ratchet.json`](formal/tcb-ratchet.json), and [`formal/kernel-facade-ratchet.json`](formal/kernel-facade-ratchet.json)) track verification coverage and enforce zero unjustified escapes. Current live counts measured by `./scripts/proof-ratchet.sh` and `scripts/check-proof-drift.py` at `Elysia@d3a4a3b6`:

* **1,610 Verus SMT proof functions** (ratchet floor `1,603`), with **0 detached `formal/verus/*.rs` files** across all 5 stack repos (all proofs colocated under `crates/<domain>/<crate>/proofs/verus/`; tombstone [`formal/verus/README.md`](formal/verus/README.md))
* **1,468 Kani CBMC harnesses** (ratchet floor `1,379`), **0 `kani::assume(` escapes locked** (`approved_escapes: []`)
* **247 Loom DPOR concurrency tests** (ratchet floor `239`)
* **2,263 Miri Tree Borrows tests** (+ **24 doctests**, ratchet floors `2,151` / `24`)
* **282/282 colocated proof manifests** (`scripts/check-proof-drift.py`: `unbound=0`, `orphans=0`, `symbols=1,524`, `constants=837`)
* **Lean 4** ATG formal certificate ([`crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean`](crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean))
* **TCB `unsafe` safety ratchet:** **`140/148` (`94.5%`) `#![forbid(unsafe_code)]` crate share** (target `88%`) and **`505,370/641,618` (`78.7%`) LOC share** (recorded `78%`, target `88%`) enforced automatically in CI.
* **Kernel facade boundary:** `rs_files=346/346`, `total_lines=92,522/92,893` (`-371`), `non_wiring_lines=73,794/74,030` (`-236` post-`#434`), `atomic_refs=444/458` (`-14`), `ordering_refs=536/544` (`-8`).

### Live Nested-L1 Baseline (`Elysia@1fa93d6b` -> `Elysia@c9434aba`)

Measured inside a **virtualized / nested L1 QEMU/KVM guest** (not bare-metal Cyrene):

| Metric | `Elysia@1fa93d6b` | `Elysia@5edbf152` | `Elysia@c9434aba` | Delta / Speedup |
| --- | ---: | ---: | ---: | --- |
| Boot time | `28.056s` | `16.079s` | - | **`-42.7%`** (`1fa93d6b` -> `5edbf152`) |
| `c_getpid` | `7,489.5 ns` | - | **`60.9-64.0 ns`** | **`-99.2%`** (`125.4x` vs fast-path baseline) |
| `c_raw_getpid` | - | - | **`76.3-90.6 ns`** | **`100.1x`** vs fast-path baseline |
| `py_getpid_avg` | - | - | **`148.8 ns`** | **`55.5x`** vs fast-path baseline |
| `getpgrp`/`getpgid(0)`/`getsid(0)`/`sched_getscheduler(0)` | - | - | **`78.8-119.4 ns`** | Guarded synchronous fast path (`#424`) |
| `c_stat_proc_self_stat` | `38,370.8 ns` | `20,981.4 ns` | **`19,106.1 ns`** | **`-50.2%` (`2.01x`)** vs `1fa93d6b` |
| `openat2("/run/../run/resolvconf")` | - | `4/4 PASS` | **`OK`** | Virtualized / nested L1 |
| Enumerated PCI devices | `9` | - | - | Virtualized / nested L1 |
| `KVM_CAP_INTERNAL_ERROR_DATA` | `1` | - | - | Virtualized / nested L1 KVM probe |
| `KVM_CAP_NR_VCPUS` | `8` | - | - | Virtualized / nested L1 KVM probe |
| `QEMU_KVM_SMP2_RUNNING` | `OK` | - | - | Virtualized / nested L1 L2 SMP check |

### Merged Security, Performance & `fs-xfs` Highlights

| Track / Area | PR(s) | Status | Verified Result / Scope |
| --- | --- | --- | --- |
| `fs-xfs` v5 Decomposition (`DAB-3707`) | `#395`, `#399`, `#401`, `#403`, `#420`, `#421`, `#425`, `#426`, `#427`, `#429`, `#430`, `#432`, `#433` | **Merged** | `11/11` slices + purple-team `RootVolume`/`DiskXfs` composition (`#432`) + deferred pinned-unlink reclaim / hardlink rename (`#433`), `run-xfstests-kvm.py`, standalone torture/chaos suite. |
| Syscall & VFS Fast Paths (`DAB-3680`) | `#410`, `#415`, `#418`, `#424` | **Merged** | Zero-alloc `walk_raw` (`#410`), cold syscall-exit lock drop (`#415`), guarded `x86_64` identity fast path (`#418`), `getpgrp`/`getpgid(0)`/`getsid(0)`/`sched_getscheduler(0)` (`#424`); zero-sudo L1 EFI deploy workflow. |
| DRM UAPI Facade Extraction (`DAB-3680`) | `#434` (`d3a4a3b6`) | **Merged** | Extracted DRM UAPI constants & validators into `crates/drivers/drm` (`elysia-drm`), cutting `non_wiring_lines` by **`-236`** (`73,794/74,030`). |
| Wave 66A Microbench (`DAB-1146`, host `--release`, Ryzen 9 9950X3D) | `#122` (`217728a1`) | **Merged** | `fd_table_find_free_gap_0_to_16000`: `7,609 ns -> 75 ns` (**101.5x**); `fd_table_insert_above_0_to_16000`: `7,765 ns -> 71 ns` (**109.4x**); `fd_table_insert_above_2048_4096`: `508 ns -> 8 ns` (**63.5x**); `rt_exec_select_next_n64_ready4`: `94 ns -> 7 ns` (**13.4x**); `fd_table_take_cloexec_4096_16set`: `9,300 ns -> 5,341 ns` (**1.74x**). |
| Wave 66B Microbench (`DAB-1147`, host `--release`, median of 3 warm runs) | `#119` (`c7b9dbcb`) | **Merged** | `block_arc_overwrite_inval_32k`: `50,404 us -> 4,455 us` (**11.31x**); `mglru_4096x128`: `19,761 us -> 3,064 us` (**6.45x**); `classic_lru_4096x128`: `2,823 us -> 1,140 us` (**2.48x**); `gds_p2p_50k` control: `50-60 ns` p50. |
| `[M21.1]` PT-1 (`DAB-1160`) | `#120` (`54920b89`) | **Merged** | Gates `/proc/<pid>/{maps,exe,cwd,root}` on ptrace/VM checks (`CWE-200`), validates `process_vm` iovecs with zeroizing write bounce buffer (`CWE-190`/`CWE-226`), hardens `kmsg` kernel-pointer scrubber (`CWE-209`). |
| `[M21.2]` PT-2 (`DAB-1161`) | `#121` (`63ad21e2`) | **Merged** | Patches 7 eBPF verifier, `ebpf74`, and `oci-sandbox` defects including partial stack-overwrite pointer smashing (`CWE-843`) and 2 Loom-reproduced TOCTOU races. |
| `[M21.7]` Malicious Hardware (`DAB-1213`) | Stack-wide ratchets | **Ongoing** | Bounded MMIO polling (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF` bus-fault rejection), copy-once DMA bounce guards (`CWE-367`), strict default-deny IOMMU/BAR/ECAM checks, IRQ storm rate-limiting, and MCE/ECC poison quarantine. |

*(Prior Wave 53-67 highlights also merged on `master`: `#107`-`#115` covering GDS LLM streaming, `splice`/xattr/`getrusage`, pure-safe `mlx5` RDMA contracts, 2oo3/TMR oracle, randomized 64-bit KVA layout, NVIDIA devfs/procfs UABI, and deterministic AMP/BMP/SMP partitioning.)*

## Target Hardware Matrix & Active Roadmap

### Reference Hardware Matrix

| Target | CPU / Platform | Graphics & Key Peripherals |
| --- | --- | --- |
| **Cyrene** (primary workstation) | AMD Ryzen 9 9950X3D (Zen 5) | NVIDIA RTX 5090, Realtek RTL8126 5GbE, MediaTek MT7925 Wi-Fi 7, Focusrite Scarlett 4i4 Gen 4, encrypted OpenZFS pools |
| **ThinkPad P16 Gen 2** (`21FA002TUS`) | 13th-Gen Intel Core | NVIDIA workstation GPU, HiDPI panel |
| **Surface Pro 11** (`X1E80100`) | Qualcomm Snapdragon X Elite (12-core ARM64) | Adreno GPU, ARM64 UEFI / ACPI / DT bring-up |

### Active Roadmap Tracks (`M54`-`M68`)

* **Pure-Rust Userspace & Desktop (`M54`-`M55`, `M65`-`M66`):** Live integration of pure-Rust PipeWire (`M54`), Systemd (`M55`), SDDM greeter (`M65`), and Vulkan KWin Wayland compositor (`M66`).
* **C-ABI Drop-Ins & Dogfood Conformance (`M67`-`M68`):** Pure-Rust C-library drop-ins (`M67`), upstream C-ABI conformance suites, L1+ dogfooding, and Firefox golden oracle (`M68`).
* **Bare-Metal Bring-Up & Multi-Device Matrix:** ThinkPad P16 Gen 2 and Surface Pro 11 LiveUSB (`M57`), Cyrene bare-metal bring-up (RTX 5090 GSP-RM + NVMe/GPU P2P DMA, RTL8126 5GbE, MT7925 Wi-Fi 7, Scarlett 4i4 Gen 4), OpenZFS ZTS conformance, and deep exploit mitigations (`ElyLD` FG-KASLR/KARL, `kcfi`, `CET SHSTK`, `HVCI`/`VTL1`).
* **Companion Documentation:** Complete 72-chapter Living Book *The Design and Implementation of the Elysian Realm Operating System - As I've Written* in [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm).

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
just test-unit               # Host unit tests for elysia-lib workspace crates
just verify-kani             # Tier 2 Kani formal verification proofs
just ci-tier0                # fmt, clippy (all targets), unit tests & links

# Create rootfs image and boot AArch64 in QEMU
just create-image
just run
```

### Pure-Rust `elysia-xtask` CLI

[`crates/tools/elysia-xtask/`](crates/tools/elysia-xtask/README.md) provides a zero-dependency, `#![forbid(unsafe_code)]` pure-Rust CLI covering 12 verification, ratchet, release, and parallel proof subcommands:

```bash
cargo run --offline -p elysia-xtask -- <subcommand> [args...]
# Subcommands:
#   proof-ratchet | proof-drift | model-refinement | kernel-facade-boundary
#   stale-brand | unsafe-ratchet | release-bump | check-publish-tiers
#   check-semver | traceability | verify-verus | verify-lean
```

## Governance & Contributing

See [`GOVERNANCE.md`](GOVERNANCE.md) and the [Public Roadmap (Project #1)](https://github.com/users/tyler274/projects/1).

* All changes land through pull requests against `master`.
* Every non-merge commit must include a DCO 1.1 `Signed-off-by: Name <email>` trailer (`git commit -s`).
* Default-branch rulesets enforce cryptographic commit signatures (`required_signatures`).
* Pull requests follow the canonical 6-section format (`## Traceability`, `## Summary`, `## Verification`, `## Unverified`, `## Impact`, `## Safety`) referencing `DAB-<n>` and the corresponding public GitHub issue.

## Showcase Demo (`DAB-1214`)

![Elysian Realm end-to-end boot-to-desktop showcase poster](https://raw.githubusercontent.com/tyler274/elysian-realm/main/assets/demos/elysian-desktop-showcase-poster.png)

Real, unmocked QEMU/KVM end-to-end boot-to-desktop capture (`1280x800`, `99.9s`, with continuous guest `ich9-intel-hda` audio: `-20.6 dB` mean / `-9.1 dB` max during playback; manifest in [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm/blob/main/assets/demos/elysian-desktop-showcase-manifest.json)):

- **Scene 1 (Boot to Desktop):** `PhiLia093` UEFI Secure Boot -> OpenZFS `rpool` -> SDDM -> KDE Plasma 6 Wayland.
- **Scene 2 (Video Playback):** `mpv 0.42.0` playing video inside the desktop.
- **Scene 3 (Music Playback):** KDE Elisa `26.12.0` with captured non-silent guest audio.
- **Scene 4 (Live Dev Loop):** `zed-editor 1.27.0` + Konsole edit + `cargo test --offline` pass.
- **Recorded media assets (published outside git):**
  - `elysian-desktop-showcase.mp4` (`1,628,859` B, H.264/AAC, SHA-256 `13260196e5e3c24dd83f8d8aae312c9b20b54263963494850c4f4804b009af2c`)
  - `elysian-desktop-showcase.webm` (`1,886,400` B, VP9/Opus, SHA-256 `c249650a8e4e42c3f9da596eba60a4e6b314ae0f73de4e2bde44796738294a7c`)

## Stack Releases & 4-Filesystem Matrix (`M23`-`M68`)

Current Elysian Realm OS Stack release pins (note: `PhiLia093 v1.0.0` and `ElyLD v1.3.0` release PRs are active in Wave 55):

| Repository | Current / Releasing Pin | Role |
| --- | --- | --- |
| [`Elysia`](https://github.com/tyler274/Elysia) | `v0.1.0-alpha.4` (`master@d3a4a3b6`) | Async Rust kernel (`149` crate manifests, `140/148` = `94.5%` `#![forbid(unsafe_code)]`) |
| [`elysian-realm`](https://github.com/tyler274/elysian-realm) | `v0.1.0-alpha.2` (`main`) | OS stack CLI, oracles, LiveUSB, `72`-chapter Living Book |
| [`PhiLia093`](https://github.com/tyler274/PhiLia093) | `v0.1.0-alpha.5` (`v1.0.0` releasing) | UEFI Boot-on-ZFS bootloader |
| [`ElyLD`](https://github.com/tyler274/ElyLD) | `v1.2.0` (`v1.3.0` releasing) | Native pure-Rust linker |
| [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) | `v3.8.5` | Pure-Rust / hardened allocator |

*(Companion repos: [`nixos`](https://github.com/tyler274/nixos), [`agent-skills`](https://github.com/tyler274/agent-skills), and [`irontomb`](https://github.com/tyler274/irontomb).)*

### 4-Filesystem Matrix (`Elysia`)

| Filesystem | License | Status |
| --- | --- | --- |
| `elysia-zfs` | `MIT OR Apache-2.0` | Primary RW root/data filesystem |
| `fs-xfs` | `MIT OR Apache-2.0` | Complete v5 core (`11/11` decomposition PRs + `#432` + `#433`) |
| `fs-f2fs` | `MIT OR Apache-2.0` | Staged (`crates/fs/fs-f2fs`) |
| `fs-bcachefs` | `MIT OR Apache-2.0` (clean-room; `bcachefs-tools` standalone `GPL-2.0-only`) | Clean-room crate (`crates/fs/fs-bcachefs`) |

### Milestones (`M23`-`M27`)

- Tracked on the [Elysian Realm Public Roadmap (Project #1)](https://github.com/users/tyler274/projects/1):
  - **`M23`**: Self-hosting fixpoint & multi-host zero-touch redeploy
  - **`M24`**: Cross-vendor CUDA-over-Vulkan AI & GPU conformance
  - **`M25`**: 4-filesystem parity, `xfstests`, and cross-pollination (`elysia-zfs`, `fs-xfs`, `fs-f2fs`, `fs-bcachefs`)
  - **`M26`**: Stack-wide unsafe-code burn-down (`elysia-ostd` hoisting) & continuous ratchets
  - **`M27`**: Pure-Rust forge (`irontomb`/`elygit`), desktop agents (`Skydive`/`Zed`/`ungate`), and Living Book / Whispersync narration

## License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for details:
Copyright 2025 Matthew Leach, Copyright 2026 Tyler Port.
