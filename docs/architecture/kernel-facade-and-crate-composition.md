# Kernel Facade and Composable Crate Architecture

Refs: `DAB-1910` (`M45.11`).

This document defines the target architecture for Elysia's kernel binary, public
library facade, self-contained subsystem crates, colocated formal proofs, and
monotonic thinness enforcement.

## 1. Design Principles

1. **Self-contained subsystem crates.** Domain logic, state machines, wire
   parsers, atomic protocols, and their formal proofs live together under
   `crates/<domain>/<crate>/`.
2. **Feature-gated public facade.** `crates/kernel/src/lib.rs` exposes the
   minimal boot-contract and identity surface by default, and offers domain
   re-exports behind opt-in `facade-*` Cargo features (`facade-core`,
   `facade-fs`, `facade-net`, `facade-sched`, `facade-security`,
   `facade-drivers`, `facade-virt`, `facade-zfs`, `facade-all`).
3. **Thin kernel binary.** `crates/kernel/src/main.rs` and `crates/kernel/src/arch/`
   wire hardware traps, page tables, boot handoff, and extracted crates together.
   Syscall dispatch shims should stay under 50 lines each and delegate policy,
   validation, and state transitions into domain crates.
4. **Colocated proofs with unified discovery.** New subsystem crates place
   Verus proofs, Lean 4 certificates, and manifest fragments next to the code
   they prove while remaining automatically discovered by repository runners and
   drift checks.
5. **Monotonic thinness.** Once extracted, non-wiring mass and raw atomic
   concurrency references must not grow back inside `crates/kernel/src/`.

## 2. Self-Contained Subsystem Crate Contract

Each extracted crate uses the layout below:

```text
crates/<domain>/<crate>/
  Cargo.toml
  src/
    lib.rs
    ...
  formal/                    # optional until proofs exist, mandatory when adding proofs
    proof-manifest.toml      # [[entry]] fragments only; [ratchet] is forbidden here
    verus/
      *.rs
    lean/
      *.lean
```

Required crate-level invariants:

- `#![no_std]` by default (optional `std` feature only for host tooling or tests).
- `#![forbid(unsafe_code)]` for every pure-safe logic, protocol, parser, and
  state-machine crate. Hardware/arch crates isolate `unsafe` to minimal audited
  boundaries with `// SAFETY:` justifications.
- `#![deny(missing_docs)]` so `docs.rs` and `RUSTDOCFLAGS="-D warnings"` stay
  clean.
- Explicit unit tests, Loom concurrency tests for atomic/lock-free paths, Kani
  bounded harnesses where applicable, and Miri Tree Borrows compatibility.
- Clean-room `MIT` or `MIT OR Apache-2.0` licensing matching the repository.

### `crates.io` Tarball Packaging Note

Published crate tarballs stay compact and `docs.rs`-clean:

- Top-level `formal/` proofs remain in git and CI.
- When a crate publishes to `crates.io` with a large `formal/` directory, its
  `Cargo.toml` may list `exclude = ["formal/**"]` (or keep only small specs) so
  the registry tarball carries only buildable source, documentation, and unit
  tests without breaking repository proof discovery.
- Colocated `formal/proof-manifest.toml` fragments must never contain
  `[ratchet]`; global ratchet caps live exclusively in the root
  `formal/proof-manifest.toml`.

## 3. Public `elysia` Library Facade Contract

`crates/kernel/src/lib.rs` preserves strict compatibility invariants:

- `#![no_std]`
- `#![forbid(unsafe_code)]`
- `#![deny(missing_docs)]`
- Minimal default API surface (`ELYSIA_BOOT_MAGIC`, `ELYSIA_KERNEL_NAME`,
  `ELYSIA_VERSION`, `ElysiaVersion`, `TargetArch`, `SecurityProfile`,
  `BootProtocol`, `ContractError`, `KernelIdentity`).
- No extra dependencies introduced by enabling `facade-*` features: all flags
  are empty feature lists exposing `pub mod facade::<domain>::<crate>` over
  the crates already declared in `crates/kernel/Cargo.toml` for the `[[bin]]`
  target.

| Feature | Facade Module | Arch Gates | Scope |
| --- | --- | --- | --- |
| `facade-core` | `elysia::facade::core` | all | Core, process, sync, timers, `elysia-lib`, `elysia-ostd`, `zswap`, `perf`, `ttd`, `ntsync` |
| `facade-fs` | `elysia::facade::fs` | all | Filesystems, VFS helpers, `dm-crypt`, `mount`, `pipe`, `stat`, `xattr` |
| `facade-net` | `elysia::facade::net` | all | Sockets, `net-fw`, `net-wg`, `net-unix`, `rdma`, `rtl8126`, `wireless` |
| `facade-sched` | `elysia::facade::sched` | `cpufreq_{amd,intel}` `x86_64`-only | `asym-sched`, `partition`, `rt`, `sched-policy`, `sched-state`, cpufreq |
| `facade-security` | `elysia::facade::security` | all | `bpf`, `bpf-jit`, `caps`, `security`, `security-wire` |
| `facade-drivers` | `elysia::facade::drivers` | `dmabuf_nvme`, `elysia_hotplug_bus`, `iommu`, `nvme`, `nvme_core`, `usb` `x86_64`-only | DRM stack, `input`, `linuxkpi`, `media`, `platform`, `tty`, storage/USB |
| `facade-virt` | `elysia::facade::virt` | `nested_svm`, `pvclock`, `vmm` `x86_64`-only | Hypervisor and nested virtualization crates |
| `facade-zfs` | `elysia::facade::zfs` | all | `elysia-zfs`, `elysia-zfs-ioctl` |
| `facade-all` | all modules above | per-item | Convenience umbrella enabling all 8 domain flags |

Proc-macro crate `elysia-macros` is intentionally excluded from `pub mod facade`
and consumed directly where procedural macros are required.

Note: `Cargo.toml` for the `elysia` package currently shares `[dependencies]`
between `[[bin]]` and `[lib]` so `facade-*` flags require zero `Cargo.lock`
changes. A future major cleanup may split the binary target into its own crate
once `crates/kernel/src/` extraction drops non-wiring mass to thin glue.

## 4. Measured `crates/kernel/src/` Baseline

Measured at commit `ef22d43` (pre-facade line count in `lib.rs` was 527 lines;
adding `pub mod facade` adds 252 wiring lines for `total_lines = 86,499` in
`formal/kernel-facade-ratchet.json`, while `non_wiring_lines` remains unchanged
at `68,773`).

- **Totals (pre-facade `ef22d43`):** `342` `.rs` files, `2,896,982` bytes,
  `86,247` lines, `68,773` non-wiring lines (excluding `lib.rs`, `main.rs`,
  `arch/**`), `458` `Atomic*` type references, `544` memory-ordering
  `Ordering::{Relaxed,Acquire,Release,AcqRel,SeqCst}` references.

### Breakdown by Top-Level Directory

| Directory | Files | Bytes | Lines | `Atomic*` | `Ordering::*` (mem) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `drivers` | 104 | 1,188,825 | 34,393 | 96 | 112 |
| `arch` | 62 | 527,960 | 15,786 | 105 | 136 |
| `process` | 45 | 340,738 | 10,661 | 115 | 92 |
| `fs` | 46 | 201,100 | 6,481 | 27 | 25 |
| `net` | 19 | 176,066 | 5,302 | 28 | 39 |
| `memory` | 16 | 119,037 | 3,476 | 35 | 30 |
| `kernel` | 15 | 117,325 | 3,476 | 39 | 50 |
| `sched` | 11 | 91,430 | 2,577 | 13 | 48 |
| `(root)` (`lib.rs`, `main.rs`) | 2 | 60,934 | 1,688 | 0 | 0 |
| `clock` | 10 | 36,064 | 1,163 | 0 | 12 |
| `console` | 6 | 22,805 | 760 | 0 | 0 |
| `interrupts` | 2 | 8,468 | 299 | 0 | 0 |
| `testing` | 1 | 3,597 | 120 | 0 | 0 |
| `sync` | 2 | 2,437 | 61 | 0 | 0 |
| `bpf` | 1 | 196 | 4 | 0 | 0 |
| **Total** | **342** | **2,896,982** | **86,247** | **458** | **544** |

### Top 15 Largest Files (`ef22d43`)

| File | Bytes | Lines | `Atomic*` | `Ordering::*` (mem) |
| --- | ---: | ---: | ---: | ---: |
| `drivers/fs/zfs.rs` | 93,816 | 2,547 | 3 | 3 |
| `drivers/vmm/kvm.rs` | 85,792 | 2,322 | 0 | 0 |
| `drivers/usb/xhci.rs` | 63,969 | 1,585 | 6 | 8 |
| `drivers/display/drm.rs` | 55,373 | 1,486 | 3 | 1 |
| `arch/x86_64/exceptions/syscall.rs` | 51,862 | 1,561 | 3 | 3 |
| `kernel/bpf.rs` | 47,308 | 1,310 | 5 | 6 |
| `main.rs` | 43,624 | 1,161 | 0 | 0 |
| `drivers/pci.rs` | 42,502 | 1,202 | 3 | 1 |
| `arch/x86_64/cpu_ops.rs` | 42,291 | 1,295 | 22 | 25 |
| `arch/arm64/exceptions/syscall.rs` | 41,064 | 1,221 | 0 | 2 |
| `drivers/media/audio.rs` | 40,465 | 1,168 | 13 | 19 |
| `drivers/chrdev/uverbs.rs` | 39,160 | 1,087 | 0 | 0 |
| `fs/mod.rs` | 38,627 | 1,132 | 5 | 6 |
| `drivers/media/video.rs` | 37,877 | 1,033 | 3 | 2 |
| `drivers/fs/xfs.rs` | 36,380 | 1,063 | 0 | 0 |

## 5. Wave-by-Wave Extraction and Proof-Colocation Roadmap

Each extraction wave moves adapter logic and atomic state out of
`crates/kernel/src/`, leaves only a thin hardware/syscall glue shim (`<50` LOC
per syscall handler), colocates matching proofs under
`crates/<domain>/<crate>/formal/`, and tightens
`formal/kernel-facade-ratchet.json` via
`scripts/check-kernel-facade-boundary.py --update`.

| Wave | Priority Adapter(s) in `crates/kernel/src/` | Target Crate(s) | Proof Colocation Focus |
| --- | --- | --- | --- |
| **W1: Storage & ZFS** | `drivers/fs/zfs.rs` (2,547 L), `drivers/fs/xfs.rs` (1,063 L) | `crates/zfs/elysia-zfs`, `crates/zfs/elysia-zfs-ioctl`, `crates/fs/fs-xfs` | `zfs_*` Verus invariants + `ZfsNvmeP2p.lean` |
| **W2: Virtualization** | `drivers/vmm/kvm.rs` (2,322 L) | `crates/virt/vmm`, `crates/virt/nested-svm`, `crates/virt/vbs` | `svm_npt`, `nested_*`, `vbs_*`, `w89a0`/`w93b`/`w95b` Verus proofs |
| **W3: Display & Media** | `drivers/display/drm.rs` (1,486 L), `drivers/media/audio.rs` (1,168 L), `drivers/media/video.rs` (1,033 L) | `crates/drivers/drm`, `crates/drivers/media` | `drm_invariants`, `hdcp_kms`, `w95a_drm_atomic_syncobj`, `w96a_alsa_mmap_ring`, `media_iso_ring`, `HdcpStateMachine.lean` |
| **W4: USB & PCI Bus** | `drivers/usb/xhci.rs` (1,585 L), `drivers/pci.rs` (1,202 L) | `crates/drivers/usb`, `crates/drivers/pci`, `crates/drivers/elysia-hotplug-bus` | `xhci_ring`, `pcie_switch`, `w83b_bus_hotplug_iommu` |
| **W5: RDMA / Verbs** | `drivers/chrdev/uverbs.rs` (1,087 L) | `crates/net/rdma` | `rdma_*` (7 modules) and `w78e1_uverbs0_abi_invariants` |
| **W6: eBPF & Security** | `kernel/bpf.rs` (1,310 L) | `crates/security/bpf`, `crates/security/bpf-jit`, `crates/security/security` | `bpf_*` (7 modules), `ebpf74_verifier`, `landlock*`, `seccomp*` |
| **W7: VFS & Syscall Shims** | `fs/mod.rs` (1,132 L), `arch/x86_64/exceptions/syscall.rs` (1,561 L), `arch/arm64/exceptions/syscall.rs` (1,221 L) | `crates/fs/vfs`, `crates/fs/mount`, `crates/core/elysia-lib` | `vfs_*`, `w72a_fs_mount_dispatch`, `w100a_linux74_syscalls`, `pt1_*`/`pt2_*` |
| **W8: Process & Sched Atomics** | `process/` (115 `Atomic*`), `memory/` (35 `Atomic*`), `sched/` (13 `Atomic*`) | `crates/core/{proc,memory,sync}`, `crates/sched/{rt,atg,sched-state}` | `sched_*`, `pi_*`, `rt_*`, `vma_*`, `Atg*Certificate.lean`, `RtExecutorBounds.lean`, `SwapDeadlockFreedom.lean` |

Note: `arch/x86_64/cpu_ops.rs` (1,295 L, 22 `Atomic*`) remains in `arch/` as
architecture-specific wiring, but pure SMP/TLB/state protocols should delegate
to `crates/core/arch`, `crates/core/cpu`, and `crates/core/elysia-cpu-hotplug`.

## 6. Mapping Colocated `proofs/` to Owning Domains

All Verus and Lean 4 proofs have been colocated with their owning crates under
`crates/<domain>/<crate>/proofs/{verus,lean}/` with sibling
`proofs/manifest.toml` fragments (`0` detached `formal/verus/*.rs` files remain
across all 5 stack repositories; tombstone: `formal/verus/README.md`).

| Proof Family (top-level `formal/`) | Owning Crate Domain |
| --- | --- |
| `zfs_*.rs`, `oci_zfs_*.rs`, `vbs_zfs_*.rs`, `swap_zfs_*.rs`, `w73e_*`, `w75f_*`, `w79a_*`, `ZfsNvmeP2p.lean` | `crates/zfs/` |
| `vbs_*.rs`, `svm_*.rs`, `nested_*.rs`, `hvci_*.rs`, `amdvi_*.rs`, `w89a0_*`, `w93b_*`, `w95b_*`, `w99*`, `m22_*` | `crates/virt/` |
| `drm_*.rs`, `hdcp_*.rs`, `nvidia_*.rs`, `nv_shim_*.rs`, `w73c_*`, `w95a_*`, `HdcpStateMachine.lean` | `crates/drivers/drm*`, `crates/drivers/elysia-nv-shim` |
| `xhci_*.rs`, `pcie_*.rs`, `nvme_*.rs`, `dmabuf_nvme_*.rs`, `media_*.rs`, `w96a_*`, `linuxkpi_*`, `m21_7_*`, `w83b_*`, `w83e_*`, `w83f_*`, `w84*` | `crates/drivers/` |
| `rdma_*.rs`, `rtl8126_*.rs`, `net74_*.rs`, `tt_sync_*.rs`, `w69h_*`, `w70d_*`, `w71e_*`, `w73g_*` | `crates/net/` |
| `bpf_*.rs`, `ebpf74_*.rs`, `landlock*.rs`, `seccomp*.rs`, `security*.rs`, `eac_*.rs`, `cve_*.rs`, `exploit_*.rs`, `w68d_*`, `w74d_*` | `crates/security/` |
| `vfs_*.rs`, `nfs_*.rs`, `wave38_fs_*.rs`, `w72a_*`, `w74e_*`, `w76a_*`, `w77*`, `w78a_*`, `w78b_*`, `w78c_*`, `w79b_*`, `w79c_*`, `w_dab1829_*` | `crates/fs/` |
| `atg_*.rs`, `asym_*.rs`, `arinc653_*.rs`, `cbs_*.rs`, `cpufreq_*.rs`, `pi_*.rs`, `rt_*.rs`, `sched_*.rs`, `schedutil_*.rs`, `scx_*.rs`, `power_cat_*.rs`, `tmr_*.rs`, `AtgSchedulerCertificate.lean`, `AtgCyreneCertificate.lean`, `RtExecutorBounds.lean` | `crates/sched/` |
| `aarch64_mmu_*.rs`, `riscv_*.rs`, `buddy_slab_*.rs`, `direct_map_*.rs`, `kva_*.rs`, `mseal_*.rs`, `page_table_*.rs`, `vma_*.rs`, `xsave_*.rs`, `zswap_*.rs`, `zram_*.rs`, `ftmr_*.rs`, `ntsync_*.rs`, `ostd_*.rs`, `perf_*.rs`, `recover_*.rs`, `uring74_*.rs`, `w98a_*`, `w100a_*`, `w100c_*`, `SwapDeadlockFreedom.lean` | `crates/core/` (and `crates/core/macho/proofs/` for `w100c_*`/`w69c_*`) |
| `crate_refinement_*.rs`, `model_refinement_*.rs`, `KernelInvariantsNonVacuous.lean` | `crates/verification/model-refinement` / repo root `formal/` |

## 7. Automated Discovery and CI Ratchets

| Script | Responsibility |
| --- | --- |
| `scripts/run-verus.sh` | Runs Verus across colocated `crates/**/proofs/verus/*.rs` (plus legacy `formal/verus/*.rs` and `crates/**/formal/verus/*.rs` if present), using relative-path slugs for logs so identical filenames never collide. |
| `scripts/check-lean.sh` | Discovers colocated `crates/**/proofs/lean/**/*.lean` (plus legacy `formal/lean/*.lean` and `crates/**/formal/lean/*.lean`) when invoked without explicit file arguments. |
| `scripts/check-proof-drift.py` | Discovers colocated `crates/**/proofs/{verus/*.rs,lean/**/*.lean}` and `proofs/manifest.toml` fragments alongside legacy paths (rejecting `[ratchet]` in fragments). |
| `scripts/proof-ratchet.sh` | Recursively scans all `*.rs` files across `crates/` and `formal/` (covering colocated `crates/**/proofs/verus/*.rs` automatically). |
| `scripts/check-kernel-facade-boundary.py` | Enforces monotonic non-growth of `rs_files`, `total_lines`, `non_wiring_lines`, `atomic_refs`, and `ordering_refs` against `formal/kernel-facade-ratchet.json` in CI job `fast-hygiene-and-tcb`. |
| `crates/tools/elysia-xtask` | Zero-dependency `#![forbid(unsafe_code)]` Rust CLI with 12 subcommands (`proof-ratchet`, `proof-drift`, `model-refinement`, `kernel-facade-boundary`, `stale-brand`, `unsafe-ratchet`, `release-bump`, `check-publish-tiers`, `check-semver`, `traceability`, `verify-verus`, `verify-lean`). |
