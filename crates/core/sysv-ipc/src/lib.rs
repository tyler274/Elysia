//! Pure-safe `#![no_std]` System V IPC semaphore sets and shared-memory
//! metadata engine (`DAB-3684`, `DAB-3680`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod sem;
pub mod shm;
pub mod uapi;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(loom)))]
mod tests;

#[cfg(all(test, loom))]
mod loom_tests;

/// Errors returned by System V IPC table operations, mapping 1:1 to POSIX errnos.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcError {
    /// `EINVAL`: invalid key, size, index, ID, or command.
    InvalidArgument,
    /// `ENOENT`: no IPC object matches the requested key.
    NotFound,
    /// `EEXIST`: `IPC_CREAT | IPC_EXCL` collided with an existing key.
    AlreadyExists,
    /// `EACCES`: caller lacks read/write permissions.
    PermissionDenied,
    /// `EPERM`: caller lacks owner/creator/root privilege.
    NotPermitted,
    /// `ENOSPC`: table or undo capacity exhausted.
    NoSpace,
    /// `EAGAIN`: non-blocking `semop` would block.
    WouldBlock,
    /// `ERANGE`: semaphore value or undo adjustment exceeds `SEMVMX`.
    RangeError,
}
