# elysia-macho

Clean-room, pure-Rust, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`,
`#![warn(missing_docs)]` macOS binary compatibility foundation for Elysia
(`DAB-1842`, Milestone M43.1). Licensed `MIT OR Apache-2.0` with zero Apple
SDK/framework material, zero APSL/GPL source code, zero macOS binaries or
blobs, and zero external runtime dependencies.

## Modules

- `macho_loader`: Bounds- and overflow-checked Universal/Fat Mach-O (`x86_64`
  and `arm64`) parser, `LC_SEGMENT_64` W^X enforcement, `LC_MAIN` validation,
  and `LC_DYLD_CHAINED_FIXUPS` rebase bounds checking.
- `darwin_ipc`: Capability-bounded Darwin BSD syscall dispatch, `mach_msg2`,
  `kqueue`, and `libdispatch` ABI contracts plus APFS case-insensitive and
  `clonefile` hook specifications targeting `elysia-zfs`.
- `bridges`: CoreAudio to `elysian-pipewire` stream planning and Metal
  (`MTLB` / AIR to Vulkan 1.3 SPIR-V) clean-room lowering trait and header
  validation contracts.
- `latch`: Single-word lock-free `AtomicDarwinLatch` tracking loaded binary
  slices, epoch, and an absorbing fault bit (`#[cfg(all(test, loom))]`).

## Corpus and Hardware Status

Synthetic structural tests run locally and in CI. Execution against an
external unmodified Mach-O corpus is deferred to `M44.1` (`DAB-1843`), and
live audio/GPU silicon validation remains `[hardware-blocked: DAB-638]`.
