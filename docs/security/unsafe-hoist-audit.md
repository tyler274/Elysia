# Audited-TCB `unsafe` Hoisting Audit & Batch Roadmap

Baseline measured at `tyler274/Elysia` `master` (`4dbf61fbd0cee4593ba4c52410aa0bee2835f1dc`) across all 11 `AUDITED_CRATES` defined in `scripts/tcb-unsafe-audit.sh`.

## 1. Quantitative Inventory (Pre-Batch 1)

| Crate | LOC | `unsafe {}` blocks | `unsafe fn` | `unsafe impl`/`trait` | Undoc `unsafe` (`tcb-unsafe-audit.sh`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `crates/kernel` | 79,350 | 352 | 87 | 81 | 108 |
| `crates/core/memory` | 13,172 | 111 | 18 | 15 | 0 |
| `crates/core/arch` | 9,337 | 70 | 0 | 0 | 0 |
| `crates/boot/elysia-uefi` | 2,365 | 45 | 13 | 0 | 43 |
| `crates/zfs/elysia-zfs-simd` | 2,619 | 44 | 20 | 0 | 0 |
| `crates/core/sync` | 3,159 | 31 | 5 | 10 | 0 |
| `crates/core/elysia-ostd` | 4,019 | 20 | 2 | 5 | 0 |
| `crates/virt/elysia-bhyve` | 759 | 14 | 0 | 0 | 0 |
| `crates/virt/elysia-riscv64-virt` | 1,129 | 14 | 1 | 0 | 0 |
| `crates/core/elysia-core` | 1,421 | 7 | 0 | 15 | 0 |
| `crates/macros` | 124 | 0 | 0 | 2 | 0 |
| **Total** | **117,454** | **708** | **146** | **128** | **151** |

Workspace pure-safe baseline after Batch 1: **309,111 / 426,525 LOC (72.4%)** (`forbid` crate share: **115/125 = 92.0%**; `forbid` LOC share: **309,808 / 426,463 = 72.6%**, target **88%**). Reaching 88% pure-safe LOC requires hoisting or moving ~65,480 LOC out of audited crates into `#![forbid(unsafe_code)]` crates.

## 2. Recurring Cross-Subsystem `unsafe` Patterns

Measured by scanning non-comment `unsafe` lines and their immediate 6-line windows across the 11 `AUDITED_CRATES` (note: a single block may match more than one pattern):

| Pattern | Hits | Primary locations |
| --- | ---: | --- |
| `raw_ptr_slice` (`from_raw_parts`, `.add`, `.offset`, `.cast`) | 140 | `crates/kernel/src/arch/*/boot/`, `drivers/fdt_prober.rs`, `arch/arm64/proc/signal.rs`, `crates/core/memory/` |
| `inline_asm` (`asm!`, `global_asm!`) | 115 | `crates/kernel/src/arch/x86_64/cpu_ops.rs`, `boot/pvh.rs`, `boot/smp.rs`, `exceptions/mod.rs` |
| `mmio_volatile` (`read_volatile`, `write_volatile`, `in*`/`out*`) | 96 | `crates/kernel/src/arch/x86_64/acpi.rs`, `typed_io.rs`, `drivers/interrupts/` |
| `ffi_extern` (`extern "C"`, `no_mangle`, `link_section`) | 69 | `crates/kernel/src/arch/*/boot/`, `crates/boot/elysia-uefi/` |
| `uaccess_copy` (`copy_nonoverlapping`, `write_bytes`, `copy_{to,from}_user`) | 51 | `crates/kernel/src/arch/*/`, `crates/core/elysia-ostd/src/uaccess.rs` |
| `frame_pt` (`cr3`, `satp`, `ttbr`, `PageTable`, `Pte`) | 38 | `crates/core/arch/src/*/memory/pg_tables.rs`, `pg_ops.rs` |
| `transmute_pod` (`transmute`, `read_unaligned`, `MaybeUninit`, `assume_init`) | 22 | `crates/core/elysia-core/src/pod.rs`, `crates/core/memory/` |
| `static_mut_percpu` (`static mut`, `SyncUnsafeCell`, `UnsafeCell`, `gs:`) | 16 | `crates/kernel/src/arch/x86_64/acpi.rs`, `crates/core/sync/src/per_cpu.rs` |

## 3. Top Hotspot Files by `unsafe {}` Block Count

1. `crates/kernel/src/arch/x86_64/cpu_ops.rs` (42)
2. `crates/core/arch/src/x86_64/memory/pg_tables.rs` (34)
3. `crates/core/memory/src/paging/test.rs` (26)
4. `crates/kernel/src/arch/x86_64/boot/pvh.rs` (20 pre-Batch 2; **1 post-Batch 2**)
5. `crates/kernel/src/arch/x86_64/boot/smp.rs` (17)
6. `crates/core/arch/src/arm64/memory/pg_tables.rs` (17)
7. `crates/kernel/src/arch/x86_64/exceptions/mod.rs` (13)
8. `crates/core/sync/src/per_cpu.rs` (13)
9. `crates/core/memory/src/allocators/smalloc.rs` (13)
10. `crates/core/memory/src/allocators/phys.rs` (13)
11. `crates/core/memory/src/allocators/slab/allocator.rs` (12)
12. `crates/core/memory/src/allocators/slab/slab.rs` (11)
13. `crates/core/arch/src/pg_ops.rs` (10)
14. `crates/kernel/src/drivers/interrupts/arm_gic_v3.rs` (9)
15. `crates/kernel/src/arch/x86_64/cpufreq/intel.rs` (9)
16. `crates/kernel/src/arch/x86_64/typed_io.rs` (8)
17. `crates/kernel/src/arch/x86_64/boot/mod.rs` (8)
18. `crates/kernel/src/arch/x86_64/acpi.rs` (8 pre-Batch 1; **2 post-Batch 1**)

## 4. Batch 1 Delivered (`DAB-760`)

- **`crates/core/sync/src/early_init.rs`** (`EarlyInitCell<T>`): lock-free write-once publication cell (`UNINIT -> INITIALIZING -> READY`, `Acquire`/`Release`, exact-once `Drop`, `cfg(loom)`-verified via `sync_prim`). Replaces `SyncUnsafeCell` + ad-hoc `AtomicBool` pairs with zero `unsafe` in callers.
- **`crates/core/elysia-ostd/src/mmio.rs`**: added bounds-checked volatile byte slice operations (`MmioRegion::read_bytes`, `MmioRegion::write_bytes`) and stride-/alignment-checked register array view (`MmioArray<V>`).
- **Kernel migration (`crates/kernel/src/arch/x86_64/acpi.rs`)**: replaced `ACPI_TABLES`, `TOPOLOGY`, `TOPOLOGY_READY`, `IVRS_DATA`, and `IVRS_LEN` with `EarlyInitCell` and routed `EarlyPhysMem::read_phys_bytes` through `MmioRegion::read_bytes`. Eliminated **6 of 8** `unsafe {}` blocks in `acpi.rs` (`8 -> 2`, **-75%**).
- **Verification**: Miri strict-provenance Tree Borrows (leak detection ON), Kani `0.68.0` (zero `kani::assume`), Loom (`LOOM_MAX_PREEMPTIONS=2`), and Verus (`formal/verus/ostd_hoist_invariants.rs`, raising `verus_proof_fns` from `417` to `421`). Also fixed 4 pre-existing `rustdoc::broken_intra_doc_links` in `crates/core/elysia-ostd/src/{extable.rs,fpu_simd.rs}`.

## 4b. Batch 2 Delivered (`DAB-760`)

- **`crates/core/sync/src/early_init.rs`** (`TakeOnceCell<T>`): lock-free single-use handoff cell (`UNINIT -> INITIALIZING -> READY -> TAKING -> TAKEN`) with `try_init`, `take`, and `take_zeroed` (volatile byte wipe + `SeqCst` compiler fence) and exact-once `Drop`.
- **`crates/core/elysia-ostd/src/mmio.rs`** (`MmioRegion::zero_bytes`): bounds-checked volatile zeroization with `SeqCst` compiler fence.
- **Kernel migration (`crates/kernel/src/arch/x86_64/boot/pvh.rs`)**: replaced `PVH_INFO`/`PVH_INFO_READY`, `BOOT_KEY_HANDOFF`/`BOOT_KEY_PRESENT`, and `PHILIA_HANDOFF_RAW`/`PHILIA_HANDOFF_PRESENT` with `EarlyInitCell`/`TakeOnceCell`, and routed all 7 physical-memory reads and the key-handoff wipe through a single `MmioRegion`. Eliminated **19 of 20** `unsafe {}` blocks in `pvh.rs` (`20 -> 1`, **-95%**).
- **Cumulative Batch 1 + 2 kernel reduction**: **25 `unsafe {}` blocks eliminated** (`acpi.rs`: `8 -> 2`; `pvh.rs`: `20 -> 1`).
- **Verification**: Verus (`formal/verus/ostd_hoist_b2_invariants.rs`), Kani (`kani_mmio_zero_bytes_bounds_checked`, `kani_take_once_cell_single_consume`), Loom (`loom_take_once_single_consumer`), Miri Tree Borrows leak-ON, dual-arch `elysia --features smp` check, `tcb-unsafe-audit.sh`, and `proof-ratchet.sh`.

## 5. Prioritized Roadmap Toward 88% Pure-Safe LOC

| Wave | Focus | Target crates/files | Estimated impact |
| --- | --- | --- | --- |
| Batch 2 | Hoist pure-safe syscall/VFS/scheduler orchestration out of `crates/kernel/src/` into `#![forbid(unsafe_code)]` crates | `crates/kernel/src/{fs,process,sched,net}/` | High LOC lever (~30k-45k LOC toward 88%) |
| Batch 3 | Replace remaining `SyncUnsafeCell` + `from_raw_parts` byte casts with `EarlyInitCell` and `elysia_core::pod` | `arch/arm64/proc/signal.rs`, `drivers/fdt_prober.rs`, `arch/x86_64/boot/smp.rs` | ~20-30 `unsafe {}` blocks eliminated |
| Batch 4 | Document all 108 undocumented `unsafe` blocks in `crates/kernel` and 43 in `crates/boot/elysia-uefi` with `// SAFETY:` comments, then promote to `STRICT_SAFETY_CRATES` | `crates/kernel`, `crates/boot/elysia-uefi` | 151 -> 0 undocumented `unsafe` blocks |
| Batch 5 | Isolate `inline_asm` / MSR / control-register wrappers into `crates/core/elysia-ostd::typed_io` and `arch::pg_ops` | `cpu_ops.rs`, `pg_tables.rs`, `cpufreq/intel.rs` | ~60-80 `unsafe {}` blocks consolidated |
| Batch 6 | Migrate `MmioArray<V>` into `arm_gic_v3.rs` and `drivers/interrupts/` array register loops | `arm_gic_v3.rs`, `ioapic`, `lapic` | Eliminates raw offset arithmetic across IRQ drivers |
