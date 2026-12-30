# `elysia-cpu-hotplug`

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` dynamic CPU hot-add and
hot-remove state machine, topology classifier, lock-free-read registry, and
quiesce/rollback planner for Elysia.

## Scope

- **State machine (`state.rs`)**: Typed `CpuState` lifecycle (`Absent`,
  `PresentOffline`, `Starting`, `Online`, `Draining`, `Quiesced`, `Parked`,
  `Faulted`), transition guards, ACPI MADT `Enabled` / `OnlineCapable` flag
  classification, FDT `status` parsing, and ARMv8 MPIDR affinity masking.
- **Concurrent registry (`registry.rs`)**: Single-word CAS-serialized
  `CpuHotplugRegistry` with wait-free `Acquire` mask reads and atomic
  last-CPU / BSP (`cpu == 0`) protection.
- **Ordered executor (`plan.rs`)**: Hardware-independent `CpuHotplugOps`
  execution with deterministic migration-target selection, arch quiesce
  checklists (`x86_64` APIC INIT/SIPI + AP park; `aarch64` PSCI
  `CPU_ON`/`CPU_OFF` + GICv3 redistributor sleep and SPI migration), and
  fail-closed rollback on mid-transition errors.

## Verification

- Standalone Verus proof: `crates/core/elysia-cpu-hotplug/proofs/verus/w83a_cpu_hotplug.rs`
- Proof manifest drop-in: `formal/proof-manifest.d/w83a-cpu-hotplug.toml`
- Kani harnesses: `src/kani_proofs.rs` (zero `kani::assume`)
- Loom DPOR models: `src/loom_tests.rs`
- Miri Tree Borrows strict-provenance leak-ON unit tests in `src/lib.rs`
