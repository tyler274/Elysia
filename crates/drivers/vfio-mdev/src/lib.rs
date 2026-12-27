// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` VFIO mediated
//! device (`mdev`) bus, virtual PCIe Type-0 config/MSI-X emulation, and M28.6
//! fail-closed multi-tenant vGPU attachment policy (`DAB-1832`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod latch;
pub mod lifecycle;
pub mod pci_cfg;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

/// Unified error type returned by fail-closed `mdev` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MdevError {
    /// Nil (all-zero) UUID is forbidden.
    InvalidUuid,
    /// Zero VM identifier is forbidden.
    InvalidVmId,
    /// An `mdev` with the given UUID already exists on the bus.
    DuplicateUuid,
    /// No `mdev` with the given UUID exists on the bus.
    NotFound,
    /// Bus reached `MAX_MDEV_DEVICES`.
    BusFull,
    /// Device is already attached to a VM (double-attach rejected).
    AlreadyAttached,
    /// Device is not attached or owned by a different VM.
    NotAttachedByOwner,
    /// Device cannot be destroyed while still attached to a VM.
    StillAttached,
    /// Device has latched a permanent fault state.
    DeviceFaulted,
    /// Device has already been destroyed.
    DeviceDestroyed,
    /// PCI configuration offset or BAR parameter is invalid.
    InvalidPciConfig,
    /// MSI-X vector count or index exceeds bounds.
    InvalidMsixVector,
    /// Target device is unconditionally denylisted host storage.
    HostStorageDenied,
    /// RTX 4090 mediated mode requires explicit opt-in and armed host restore.
    MediatedOptInRequired,
    /// Host-restore state transition attempted an invalid or skipped-FLR step.
    InvalidRestoreTransition,
}
