# elysia

Core `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency kernel identity
and contract primitives for the **Elysia** kernel (Miss Pink Elf♪), the
high-assurance, Linux-compatible async Rust OS kernel in the
[Elysian Realm OS Stack](https://github.com/tyler274/elysian-realm)
(derived upstream from [`hexagonal-sun/elysia-kernel`](https://github.com/hexagonal-sun/elysia-kernel)).

## Scope

This crate defines shared, architecture-neutral contract types used across the
kernel, bootloader, and host tooling:

- `ElysiaVersion` and `ELYSIA_VERSION` (with SemVer-compatible ordering)
- `ELYSIA_BOOT_MAGIC` (boot contract magic value)
- `TargetArch` (`x86_64`, `aarch64`, `riscv64`)
- `SecurityProfile` (`strict`, `balanced`, `performance`, `rt-deterministic`)
- `BootProtocol` (`uefi-sprout`, `pvh`, `fdt`) and architecture compatibility checks
- `KernelIdentity` and `ContractError` for validating boot-time kernel descriptors

## Supported Targets

| Architecture | Pointer Width | Base Page Size | Supported Boot Protocols |
| --- | --- | --- | --- |
| `x86_64` | 64-bit | 4096 B | `uefi-sprout`, `pvh` |
| `aarch64` | 64-bit | 4096 B | `uefi-sprout`, `fdt` |
| `riscv64` | 64-bit | 4096 B | `fdt` |

## Roadmap

Elysia is developed in the
[`tyler274/Elysia`](https://github.com/tyler274/Elysia) repository.
The `0.1.0-alpha.1` release establishes the crate namespace and core contract
primitives while the remaining subsystems are consolidated into the
domain-grouped Elysia workspace layout.

## License

Licensed under the MIT License. See [LICENSE](LICENSE).
