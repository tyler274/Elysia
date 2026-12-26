# `elysia-ostd`

Audited hardware-unsafe TCB for Elysia: safe APIs over DMA memory and other hardware resources

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `crates/core/elysia-ostd`
- **Version:** `0.1.0`
- **License:** `MIT`
- **Properties:** `#![no_std]`, Kani harnesses, Library crate

## Modules

- `src/dma.rs`
- `src/dma_typed.rs`
- `src/extable.rs`
- `src/fpu_simd.rs`
- `src/kani_proofs.rs`
- `src/mmio.rs`
- `src/typed_frame.rs`
- `src/typed_io.rs`
- `src/uaccess.rs`

## Build & Test

```sh
cargo test -p elysia-ostd
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
