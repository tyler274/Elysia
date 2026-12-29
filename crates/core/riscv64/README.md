# `riscv64`

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` RISC-V 64 ISA primitives for Elysia.

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/riscv64`
- **Version:** `0.2.2`
- **License:** `MIT`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Library crate

## Modules

- `src/sv_mmu.rs` - Privileged Spec v1.12 `Sv39`/`Sv48`/`Sv57` `Satp`, `Pte64`, `W^X`, hugepage alignment, and canonical VA validation.
- `src/pmp.rs` - Physical Memory Protection (`pmpcfg`/`pmpaddr`) decoder and lowest-index-wins checker.
- `src/sbi.rs` - `SBI v2.0` extension IDs, `Sbiret`, `HartMask`, `HsmState`, `validate_hart_start_addr`, and `AtomicHsmLatch`.
- `src/elf.rs` - Overflow-checked static `ELF64` executable validator.
- `src/sud.rs` - Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`) state machine and `siginfo_t` builder.
- `src/hwprobe.rs` - Linux `riscv_hwprobe(2)` ABI keys, flags, pairs, and fail-closed evaluator.
- `src/irq.rs` - `PLIC` and `CLINT` MMIO register layout calculators and checked timer deadline helpers.
- `src/trap.rs` - S-mode `scause` decoding and `sstatus` user-return / `SD` helpers.
- `src/rvv.rs` - `RVV 1.0` `VLEN`/`ELEN`, `vtype`, `vl`, and `VS`/`FS` extension context-state validation.

## Build & Test

```sh
cargo test -p riscv64 --target x86_64-unknown-linux-gnu
```
