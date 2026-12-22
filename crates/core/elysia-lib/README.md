# elysia-lib

Architecture-independent kernel building blocks for operating systems.

`elysia-lib` is a thin re-export facade over the composable workspace crates (`elysia-core`, `cpu`, `pci`, `proc`, `sync`, `memory`, `arch`, `vfs`, `fs-{ext4,fat32,squashfs,tmpfs}`, `proc-vm`), designed to run in a `no_std` environment and preserve backwards-compatible feature gates.

## Feature gates

| Feature         | Enables                                               | Implies               |
|-----------------|-------------------------------------------------------|-----------------------|
| `sync`          | Synchronisation primitives (spinlock, mutex, rwlock…) | -                     |
| `alloc`         | Memory allocators (buddy, slab) and collection types  | `sync`                |
| `paging`        | Page tables, PTE helpers                              | `alloc`               |
| `address_space` | Kernel/user address-space traits and access kinds     | `paging`              |
| `proc`          | Process identity types (UID/GID, capabilities)        | -                     |
| `fs`            | VFS traits, path manipulation, block I/O              | `proc`, `sync`        |
| `proc_vm`       | Process virtual-memory management (mmap, brk, CoW)    | `address_space`, `fs` |
| `kbuf`          | Async-aware circular kernel buffers                   | `sync`                |
| `all`           | Everything above                                      | all of the above      |

## Quick start

Add `elysia-lib` to your `Cargo.toml` with only the features you need:

```toml
[dependencies]
elysia-lib = { version = "0.2", features = ["sync", "proc"] }
```

## The `CpuOps` trait

Most synchronisation and memory primitives are generic over a
[`CpuOps`](https://docs.rs/elysia-lib/latest/elysia-lib/trait.CpuOps.html)
implementation. This trait abstracts the handful of arch-specific operations
(core ID, interrupt masking, halt) that the portable code depends on.

## License

Licensed under the MIT license. See [LICENSE](../LICENSE) for details.
