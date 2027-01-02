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
  * **223 Linux `x86_64` syscalls** dispatched via `SYSCALL`/`SYSRET`.
  * AMD Zen 5 CPU feature enablement behind `CPUID` with fallbacks (`SMAP`, `ERMS`/`FSRM` `copy_user`, `FSGSBASE`, `RDSEED`, `CLZERO`, `MOVDIR*`, `XSAVE`).
  * [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) kernel heap integration and native [`ElyLD`](https://github.com/tyler274/ElyLD) linking support.
* **`AArch64`**
  * Boots QEMU `virt` from EL2 to EL1 with SMP, GICv2/v3, PL011 UART, and firmware PSCI poweroff.
  * **200 Linux `aarch64` syscalls**.
  * Runs dynamically linked Arch/Alpine Linux userspace (`bash`, BusyBox, coreutils, `ps`, `top`, `strace`).
  * Early Qualcomm Snapdragon X (`X1E80100`) platform bring-up.
* **`RISC-V64`**
  * S-mode bring-up on QEMU `virt` with Sv39 `W^X` paging, OpenSBI HSM SMP, and U-mode PID 1 (`crates/core/riscv64`, `crates/virt/elysia-riscv64-virt`).

### Async Core & Modular Workspace

* Non-trivial syscalls are written as Rust `async` functions; spinlocks cannot be held across `.await` points, and `.interruptable()` lets signals cleanly interrupt pending waits.
* **132 crate manifests** under [`crates/`](crates/) (alongside the root kernel, `elysia-macros`, `uefi-stub`, and `usertest`), organized into 8 domain groups (`crates/{core,sched,fs,zfs,net,drivers,security,virt}/`) covering core/arch/memory/VFS (`elysia-lib` facade), filesystems (`ext4`, `fat32`, `squashfs`, `tmpfs`, `overlayfs`, `procfs`, `sysfs`, `cgroup2`, `devfs`, `anon`), pure-Rust ZFS, networking/RDMA, storage/PCIe/USB/media/wireless drivers, graphics/DRM (`drm`, `drm-amd`, `drm-intel`, `drm-msm`), container sandboxing/leases (`oci-sandbox`, `zfs-container-lease`, `eac-lockdown`), virtualization/VBS/eBPF (`vmm-nested-multi`, `cve-proofs`), real-time and asymmetric scheduling, arithmetic tensor geometry bounds, compressed RAM (`zswap`), and time-travel debugging.
* [`crates/elysia`](crates/elysia/) defines the `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency kernel identity and boot contract crate (`0.1.0-alpha.1`), kept at its exact path and package name for crates.io Trusted Publishing.
* `crates/zfs/elysia-zfs` is the canonical Cargo package name for the pure-Rust OpenZFS core.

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

### Pure-Rust ZFS & Storage

* VFS with `ext4`, `fat32`, `squashfs`, `tmpfs`, `overlayfs`, `procfs`, `sysfs`, `cgroup2`, `devfs`, `pidfs`, NVMe (`nvme`, `nvme-core`), `dm-crypt` (`dm-crypt`), and `virtio-blk`.
* Pure-Rust OpenZFS core (`crates/zfs/elysia-zfs`, `crates/zfs/elysia-zfs-simd`, `crates/zfs/elysia-zfs-ioctl`, `crates/zfs/elysia-zfs-cli`): read-write encrypted datasets (`aes-256-gcm` `/dev/zfs` key delivery with OpenZFS round-trip interop), read-write `RAIDZ1`/`RAIDZ2` pools, feature-flag compatibility testing, and ongoing upstream ZTS conformance work.

### Graphics, Networking, Compatibility & Time-Travel Debugging

* `virtio-gpu` / DRM GEM with PRIME `dma-buf` export and import.
* NVIDIA GSP-RM message-queue framing and typed post-`INIT_DONE` RPC layer paired with the LinuxKPI / NVIDIA shim crates (`linuxkpi`, `crates/drivers/elysia-nv-shim`).
* Networking and RDMA: Unix/netlink/firewall/WireGuard/RTL8126/Wi-Fi cores (`net-{fw,wg,unix,msg,sockopt}`, `rtl8126`, `wireless`) and `/dev/infiniband/uverbs0` legacy write ABI backed by the verified RDMA resource DAG and DMA-pin model (`rdma`).
* Cross-OS and debugging: `/dev/ntsync` NT synchronization primitives (`ntsync`), Mach-O loader (`macho`), PMU/perf tracing (`perf`), and reversible time-travel debugging (`ttd`, `crates/core/elysia-ttd`).

### Formal Verification & Proof-Carrying CI

Monotonic CI ratchets ([`formal/proof-ratchet.json`](formal/proof-ratchet.json) and [`formal/tcb-ratchet.json`](formal/tcb-ratchet.json)) track verification coverage and enforce zero unjustified escapes. Current live counts measured by `./scripts/proof-ratchet.sh` at `Elysia@2a152e42`:

* **1,610 Verus SMT proof functions** (ratchet floor `1,603`), with **0 detached `formal/verus/*.rs` files** across all 5 stack repos (all proofs colocated under `crates/<domain>/<crate>/proofs/verus/`; tombstone [`formal/verus/README.md`](formal/verus/README.md))
* **1,444 Kani CBMC harnesses** (ratchet floor `1,379`), **0 `kani::assume(` escapes locked** (`approved_escapes: []`)
* **246 Loom DPOR concurrency tests** (ratchet floor `239`)
* **2,227 Miri Tree Borrows tests** (+ **24 doctests**, ratchet floors `2,151` / `24`)
* **Lean 4** ATG formal certificate ([`crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean`](crates/sched/elysia-atg-cyrene-sim/proofs/lean/AtgCyreneCertificate.lean))
* **TCB `unsafe` safety ratchet:** **`140/148` (`94.5%`) `#![forbid(unsafe_code)]` crate share** (target `88%`) and **`489,843/626,104` (`78.2%`) LOC share** (recorded `78%`, target `88%`) enforced automatically in CI.

### Live Nested-L1 Baseline (`Elysia@1fa93d6b` -> `Elysia@c9434aba`)

Measured inside a **virtualized / nested L1 QEMU/KVM guest** (not bare-metal Cyrene):

| Metric | `Elysia@1fa93d6b` | `Elysia@5edbf152` | `Elysia@c9434aba` | Delta / Speedup |
| --- | ---: | ---: | ---: | --- |
| Boot time | `28.056s` | `16.079s` | - | **`-42.7%`** (`1fa93d6b` -> `5edbf152`) |
| `c_getpid` | `7,489.5 ns` | - | **`60.9 ns`** | **`-99.2%`** (`125.4x` vs fast-path baseline) |
| `c_raw_getpid` | - | - | **`76.3 ns`** | **`100.1x`** vs fast-path baseline |
| `c_stat_proc_self_stat` | `38,370.8 ns` | `20,981.4 ns` | **`19,106.1 ns`** | **`-50.2%` (`2.01x`)** vs `1fa93d6b` |
| `openat2("/run/../run/resolvconf")` | - | `4/4 PASS` | **`OK`** | Virtualized / nested L1 |
| Enumerated PCI devices | `9` | - | - | Virtualized / nested L1 |
| `KVM_CAP_INTERNAL_ERROR_DATA` | `1` | - | - | Virtualized / nested L1 KVM probe |
| `KVM_CAP_NR_VCPUS` | `8` | - | - | Virtualized / nested L1 KVM probe |
| `QEMU_KVM_SMP2_RUNNING` | `OK` | - | - | Virtualized / nested L1 L2 SMP check |

### `fs-xfs` Decomposition Complete (`DAB-3707`, All 11/11 PRs Merged)

| Item | Ticket | PR | Commit | Status | Scope |
| --- | --- | --- | --- | --- | --- |
| Slice 1/9 | `DAB-3709` | `#395` | `c78c69a7` | Merged | Hardened low-level v5 format parsers |
| Slice 2/9 | `DAB-3710` | `#403` | `5396511b` | Merged | Hardened `btree`, `dir2`, and `xattr` codecs |
| Slice 3/9 | `DAB-3711` | `#420` | `2692a596` | Merged | Hardened XLOG recovery module |
| Slice 4/9 | `DAB-3712` | `#421` | `ba362a96` | Merged | AG B+tree validator and `bmbt`/`dir3` layout helpers |
| Slice 5/9 | `DAB-3713` | `#425` | `08aa0aa4` | Merged | Pure-safe ownership ledger and bounded `WriteBatch` |
| Slice 6/9 | `DAB-3714` | `#426` | `125b73ee` | Merged | Hardened native v5 `xattr` module |
| Slice 7/9 | `DAB-3715` | `#427` | `cde62497` | Merged | Hardened `quota` and `realtime` core |
| Slice 8/9 | `DAB-3716` | `#430` | `fb957b24` | Merged | `RootVolume`, deferred validation, and hardening |
| Slice 9/9 | `DAB-3717` | `#429` | `9f937f23` | Merged | v5 mount validation, `readdir` handling, and `statfs` RO flags |
| Test 10/11 | `DAB-3718` | `#399` | `51f6a33f` | Merged | `xfstests` KVM harness (`auto` group, pin, fail-closed ratchet) |
| Test 11/11 | - | `#401` | `4c671348` | Merged | Standalone torture, crash-chaos, and perf suite |

### `x86_64` Syscall Fast-Path Extension (`#424`)

Merged on `master` (`#424`, `21cfb330`): extended the guarded synchronous
`x86_64` syscall fast path beyond `getpid`/`getppid` to `getpgrp`, `getpgid(0)`,
`getsid(0)`, and `sched_getscheduler(0)`.

### Recent Wave 53-67 Highlights & Published Benchmarks

**Recently merged on `master`:**

* **Storage, RDMA, Isolation & Hardening:** GDS LLM streaming and ARC backpressure (`#115`, `dmabuf-nvme`), `splice`/xattr/`getrusage` unblocking `cc_hello` (`#113`), pure-safe `mlx5` RDMA cmd/WQE/CQE and GPUDirect contracts (`#112`), multi-VM 2oo3/TMR oracle and WCET evaluator (`#110`, `elysia-tmr-oracle`), randomized 64-bit KVA layout and guard-page capstone (`#109`), clean-room NVIDIA devfs/procfs UABI (`#108`, `elysia-nv-uabi`), and deterministic AMP/BMP/SMP partitioning (`#107`, `elysia-partition`).

**Open Wave 66-68 PRs (in review / not yet merged on `master`):**

| Track | PR | Measured Result / Scope |
| --- | --- | --- |
| Wave 66A (`DAB-1146`, host `--release` microbench, Ryzen 9 9950X3D) | `#122` (open) | `fd_table_find_free_gap_0_to_16000`: `7,609 ns -> 75 ns` (**101.5x**); `fd_table_insert_above_0_to_16000`: `7,765 ns -> 71 ns` (**109.4x**); `fd_table_insert_above_2048_4096`: `508 ns -> 8 ns` (**63.5x**); `rt_exec_select_next_n64_ready4`: `94 ns -> 7 ns` (**13.4x**); `fd_table_take_cloexec_4096_16set`: `9,300 ns -> 5,341 ns` (**1.74x**). |
| Wave 66B (`DAB-1147`, host `--release` median of 3 warm runs) | `#119` (open) | `block_arc_overwrite_inval_32k`: `50,404 us -> 4,455 us` (**11.31x**); `mglru_4096x128`: `19,761 us -> 3,064 us` (**6.45x**); `classic_lru_4096x128`: `2,823 us -> 1,140 us` (**2.48x**); `gds_p2p_50k` control: `50-60 ns` p50. |
| `[M21.1]` PT-1 (`DAB-1160`) | `#120` (open) | Gates `/proc/<pid>/{maps,exe,cwd,root}` on ptrace/VM checks (`CWE-200`), validates `process_vm` iovecs with zeroizing write bounce buffer (`CWE-190`/`CWE-226`), hardens `kmsg` kernel-pointer scrubber near EOF and on unprefixed canonical pointers (`CWE-209`). |
| `[M21.2]` PT-2 (`DAB-1161`) | `#121` (open) | Patches 7 eBPF verifier, `ebpf74`, and `oci-sandbox` defects including partial stack-overwrite pointer smashing (`CWE-843`) and 2 Loom-reproduced TOCTOU races. |
| `[M21.7]` Malicious Hardware (`DAB-1213`) | In progress | Bounded MMIO polling (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF` bus-fault rejection), copy-once DMA bounce guards (`CWE-367`), strict default-deny IOMMU/BAR/ECAM checks, IRQ storm rate-limiting, and MCE/ECC poison quarantine. |

## Target Hardware Matrix & Active Roadmap

### Reference Hardware Matrix

| Target | CPU / Platform | Graphics & Key Peripherals |
| --- | --- | --- |
| **Cyrene** (primary workstation) | AMD Ryzen 9 9950X3D (Zen 5) | NVIDIA RTX 5090, Realtek RTL8126 5GbE, MediaTek MT7925 Wi-Fi 7, Focusrite Scarlett 4i4 Gen 4, encrypted OpenZFS pools |
| **ThinkPad P16 Gen 2** (`21FA002TUS`) | 13th-Gen Intel Core | NVIDIA workstation GPU, HiDPI panel |
| **Surface Pro 11** (`X1E80100`) | Qualcomm Snapdragon X Elite (12-core ARM64) | Adreno GPU, ARM64 UEFI / ACPI / DT bring-up |

### Active Roadmap Tracks

* **Workspace & Releases:** Consolidate into the domain-grouped Elysia workspace layout with automated `crates.io` Trusted Publishing releases (SemVer) for `elysia`.
* **Bare-Metal Bring-Up & Drivers:** Complete live hardware oracle validation across the 3-device matrix: RTX 5090 GSP-RM + closed-source shim + NVMe/GPU P2P DMA, AMD/Intel/Qualcomm GPUs via Vulkan/`wgpu`, full xHCI/USB4/HID/audio, RTL8126 5GbE, and MT7925 Wi-Fi 7.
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

## Stack Status, Unsafe-Code Ratchet & Roadmap (`M23`-`M27`)

Live snapshot synced across all 8 ElyOS stack repositories (`DAB-1453`, baseline `elysian-realm/formal/unsafe-ratchet.json` at `a31c3fe2`):

| Repository | Release / Pin | Subcrate READMEs | `#![forbid(unsafe_code)]` | Unsafe Lines | Missing `SAFETY:` |
| --- | --- | ---: | ---: | ---: | ---: |
| [`Elysia`](https://github.com/tyler274/Elysia) | `master` | `134/134` | `120/134` | `11,242` | `844` |
| [`elysian-realm`](https://github.com/tyler274/elysian-realm) | `main` | `77/77` | `71/77` | `4,371` | `230` |
| [`PhiLia093`](https://github.com/tyler274/PhiLia093) | `v0.1.0-alpha.4` | `17/17` | `13/17` | `466` | `8` |
| [`ElyLD`](https://github.com/tyler274/ElyLD) | `v1.1.3` | `22/22` | `13/22` | `283` | `80` |
| [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) | `v3.8.3` | `13/13` | `1/12` | `16,676` | `1,307` |

*(Companion repos: [`nixos`](https://github.com/tyler274/nixos), [`agent-skills`](https://github.com/tyler274/agent-skills), and [`irontomb`](https://github.com/tyler274/irontomb). Note `ElyMalloc`'s `unsafe-ratchet.json` baseline covers `12` audited crates; all `13` workspace subcrate `Cargo.toml` manifests carry a `README.md`.)*

### 4-Filesystem Matrix (`Elysia`)

| Filesystem | License | Status |
| --- | --- | --- |
| `elysia-zfs` | `MIT OR Apache-2.0` | Primary RW root/data filesystem |
| `fs-xfs` | `MIT OR Apache-2.0` | Active (RW v5 promotion tracked in Wave 76A) |
| `fs-f2fs` | `MIT OR Apache-2.0` | Staged in Wave 77A (`Elysia#175`) |
| `fs-bcachefs` | `MIT OR Apache-2.0` (clean-room; `bcachefs-tools` standalone `GPL-2.0-only`) | Planned in Wave 78A (`DAB-1393`) |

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
