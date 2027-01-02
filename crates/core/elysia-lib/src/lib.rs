//! # elysia_lib
//!
//! Architecture-independent kernel building blocks for operating systems.
//!
//! `elysia_lib` is a thin compatibility facade re-exporting the modular
//! Elysia workspace crates behind the traditional feature gates:
//!
//! - [`error`] — Unified kernel error types and POSIX errno mapping (`elysia-core`).
//! - [`memory`] — Typed addresses, memory regions, page allocators,
//!   address-space management, and process VM (`memory`, `proc-vm`).
//! - [`sync`] — Async-aware spinlocks, mutexes, rwlocks, condvars, channels,
//!   and per-CPU storage *(feature `sync`, `sync`)*.
//! - [`fs`] — VFS traits (`Filesystem`, `Inode`, `BlockDevice`), path
//!   manipulation, and filesystem drivers *(feature `fs`, `vfs`,
//!   `fs-*`)*.
//! - [`proc`] — Process identity types and Linux-compatible capabilities
//!   *(feature `proc`, `proc`)*.
//! - [`arch`] — Architecture-specific paging support *(feature `paging`, `arch`)*.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "paging")]
pub use arch;
pub use cpu::{
    arm64_esr, arm64_sigframe, cpu_features, fault_recovery, fpu_state, hybrid_abi, partition, pkru,
};
pub use elysia_core::{CpuOps, error};
#[cfg(feature = "fs")]
pub use elysia_core::{driver, pod};
pub use pci;
#[cfg(feature = "proc")]
pub use proc;
#[cfg(feature = "sync")]
pub use sync;

/// Virtual filesystem traits, path utilities, block helpers, and concrete
/// filesystem drivers.
#[cfg(feature = "fs")]
pub mod fs {
    pub use vfs::*;

    /// Concrete filesystem implementations.
    pub mod filesystems {
        pub use fs_ext4 as ext4;
        pub use fs_fat32 as fat32;
        pub use fs_squashfs as squashfs;
        pub use fs_tmpfs as tmpfs;
    }
}

/// Memory management primitives and (with `proc_vm`) process virtual memory.
pub mod memory {
    pub use memory::*;
    #[cfg(feature = "proc_vm")]
    pub use proc_vm;
}

#[cfg(test)]
#[allow(missing_docs)]
pub mod test {
    pub use elysia_core::test::MockCpuOps;
}
