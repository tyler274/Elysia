# linuxkpi

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) clean-room LinuxKPI
compatibility models and module-loader contracts for Elysia driver shims
(`MIT`).

## Modules

- **`errno`:** negative Linux errno values and `ERR_PTR` / `IS_ERR` range checks.
- **`gfp`:** `gfp_t` allocation flag validation.
- **`sync`:** `completion`, `mutex`, `rwlock`, and bounded `wait_queue` state machines.
- **`workqueue`:** bounded FIFO deferred-work queue with duplicate suppression and cancellation.
- **`dma`:** `dma_addr_t` alignment and bounded `sg_table` validation.
- **`mmio`:** BAR cache-mode and `io_remap_pfn_range` window bounds checks.
- **`chrdev`:** `dev_t` (`MKDEV`/`MAJOR`/`MINOR`), `miscdevice`, and `_IOC` encoding.
- **`module_abi`:** clean-room module/symbol ABI export table, calling-context
  validation, and module lifecycle reference tracking.
- **`contracts`:** IRQ-safe spinlock (`spin_lock_irqsave`/`unlock_irqrestore`),
  bounded IRQ registration/masking table, coherent DMA pool with mask and
  leak-free teardown checks, and process-context workqueue execution contract.
- **`loader_hook`:** relocatable module loader hook contract for `ElyLD`
  enforcing strict W^X (`RWX` rejected), section/relocation bounds and overflow
  safety, and export-table symbol ABI resolution.

## Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Host unit tests (`cargo test -p linuxkpi --target x86_64-unknown-linux-gnu`),
  Miri Tree Borrows with strict provenance and leak detection enabled,
  zero-`kani::assume` Kani harnesses, and unbounded Verus SMT invariants in
  `formal/verus/linuxkpi_nvshim_contracts_invariants.rs`.

## License

`MIT`.
