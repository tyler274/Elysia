//! Pure-safe BSD `flock(2)` operation decoding and advisory lock table.
//!
//! No scheduler or locking primitives live here; the kernel facade wraps
//! [`FlockTable`] in a `CondVar` and translates wakeup flags directly into
//! `WakeupType::All` or `WakeupType::None`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod posix;

pub use posix::{
    ByteRange, F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_RDLCK, F_SETLK, F_SETLKW,
    F_UNLCK, F_WRLCK, FcntlLockCmd, LockConflict, LockKind, LockRequestKind, PosixLockError,
    PosixLockOwner, PosixLockTable, PosixSetOutcome, PrepareLockError, PreparedLockReq,
    RAW_FLOCK_SIZE, RawFlock, SEEK_CUR, SEEK_END, SEEK_SET, decode_fcntl_lock_cmd,
    decode_lock_request, lock_access_allowed, prepare_fcntl_lock, resolve_lock_range,
};

use alloc::collections::{BTreeMap, BTreeSet};

/// Shared lock (`LOCK_SH`).
pub const LOCK_SH: i32 = 1;
/// Exclusive lock (`LOCK_EX`).
pub const LOCK_EX: i32 = 2;
/// Non-blocking modifier (`LOCK_NB`).
pub const LOCK_NB: i32 = 4;
/// Unlock (`LOCK_UN`).
pub const LOCK_UN: i32 = 8;

/// Error returned when decoding an invalid `flock(2)` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlockError {
    /// Unrecognized lock operation (`EINVAL`).
    InvalidValue,
}

/// Decoded lock action with `LOCK_NB` separated out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlockAction {
    /// Acquire a shared lock.
    Shared,
    /// Acquire an exclusive lock.
    Exclusive,
    /// Release any lock held by this open file description.
    Unlock,
}

/// Decoded `flock(2)` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedFlock {
    /// Lock action (`SH`, `EX`, or `UN`).
    pub action: FlockAction,
    /// Whether `LOCK_NB` was set.
    pub nonblock: bool,
}

/// Decodes a raw `flock(2)` `operation` integer.
pub const fn decode_flock_op(operation: i32) -> Result<DecodedFlock, FlockError> {
    let nonblock = (operation & LOCK_NB) != 0;
    let op = operation & !LOCK_NB;
    let action = match op {
        LOCK_SH => FlockAction::Shared,
        LOCK_EX => FlockAction::Exclusive,
        LOCK_UN => FlockAction::Unlock,
        _ => return Err(FlockError::InvalidValue),
    };
    Ok(DecodedFlock { action, nonblock })
}

/// Outcome of a synchronous [`FlockTable::try_acquire`] attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcquireOutcome {
    /// Whether the lock was acquired immediately.
    pub acquired: bool,
    /// Whether waiters should be woken (for example, on `EX -> SH` downgrade).
    pub wake_waiters: bool,
}

/// Per-inode advisory BSD lock state tracking open file description IDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InodeFlock {
    shared: BTreeSet<u64>,
    exclusive: Option<u64>,
}

impl InodeFlock {
    /// Returns `true` if no shared or exclusive holders remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shared.is_empty() && self.exclusive.is_none()
    }

    /// Returns `true` if an exclusive holder currently owns the lock.
    #[must_use]
    pub const fn has_exclusive(&self) -> bool {
        self.exclusive.is_some()
    }

    /// Attempts to acquire a shared or exclusive lock for `open_file_id`.
    ///
    /// Upgrades (`SH -> EX`) succeed when `open_file_id` is the sole holder.
    /// Downgrades (`EX -> SH`) always succeed for the current owner.
    pub fn try_acquire(&mut self, open_file_id: u64, exclusive: bool) -> bool {
        if exclusive {
            let blocked = self.exclusive.is_some_and(|owner| owner != open_file_id)
                || self.shared.iter().any(|&owner| owner != open_file_id);
            if blocked {
                return false;
            }
            self.shared.remove(&open_file_id);
            self.exclusive = Some(open_file_id);
            true
        } else {
            let blocked = self.exclusive.is_some_and(|owner| owner != open_file_id);
            if blocked {
                return false;
            }
            if self.exclusive == Some(open_file_id) {
                self.exclusive = None;
            }
            self.shared.insert(open_file_id);
            true
        }
    }

    /// Releases any lock held by `open_file_id`. Returns `true` if state changed.
    pub fn release(&mut self, open_file_id: u64) -> bool {
        let mut changed = self.shared.remove(&open_file_id);
        if self.exclusive == Some(open_file_id) {
            self.exclusive = None;
            changed = true;
        }
        changed
    }
}

/// System-wide advisory `flock(2)` table keyed by inode identifier `K`.
#[derive(Clone, Debug)]
pub struct FlockTable<K: Ord + Copy> {
    by_inode: BTreeMap<K, InodeFlock>,
    by_file: BTreeMap<u64, K>,
}

impl<K: Ord + Copy> Default for FlockTable<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord + Copy> FlockTable<K> {
    /// Creates an empty flock table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_inode: BTreeMap::new(),
            by_file: BTreeMap::new(),
        }
    }

    /// Returns the number of tracked open file descriptions holding locks.
    #[must_use]
    pub fn active_files(&self) -> usize {
        self.by_file.len()
    }

    /// Returns the number of inodes with active lock entries.
    #[must_use]
    pub fn active_inodes(&self) -> usize {
        self.by_inode.len()
    }

    /// Attempts to acquire a lock on `inode_id` for `file_id`.
    pub fn try_acquire(&mut self, inode_id: K, file_id: u64, exclusive: bool) -> AcquireOutcome {
        let prev_exclusive = self
            .by_inode
            .get(&inode_id)
            .is_some_and(InodeFlock::has_exclusive);
        let entry = self.by_inode.entry(inode_id).or_default();
        if entry.try_acquire(file_id, exclusive) {
            // Cleanly release any previous inode lock held by this open file
            // description so rebinding never leaks a permanent ghost lock.
            if let Some(prev_inode) = self.by_file.insert(file_id, inode_id)
                && prev_inode != inode_id
                && let Some(prev_entry) = self.by_inode.get_mut(&prev_inode)
            {
                let _ = prev_entry.release(file_id);
                if prev_entry.is_empty() {
                    self.by_inode.remove(&prev_inode);
                }
            }
            AcquireOutcome {
                acquired: true,
                wake_waiters: prev_exclusive && !exclusive,
            }
        } else {
            if entry.is_empty() {
                self.by_inode.remove(&inode_id);
            }
            AcquireOutcome {
                acquired: false,
                wake_waiters: false,
            }
        }
    }

    /// Explicitly unlocks `inode_id` for `file_id`, returning `true` if waiters
    /// should be woken.
    pub fn unlock(&mut self, inode_id: K, file_id: u64) -> bool {
        if self.by_file.get(&file_id) == Some(&inode_id) {
            self.by_file.remove(&file_id);
        }
        let mut woke = false;
        if let Some(entry) = self.by_inode.get_mut(&inode_id) {
            woke = entry.release(file_id);
            if entry.is_empty() {
                self.by_inode.remove(&inode_id);
            }
        }
        woke
    }

    /// Releases any lock associated with `open_file_id` on close.
    /// Returns `true` if waiters should be woken.
    pub fn release_open_file(&mut self, open_file_id: u64) -> bool {
        let Some(inode_id) = self.by_file.remove(&open_file_id) else {
            return false;
        };
        let mut woke = false;
        if let Some(entry) = self.by_inode.get_mut(&inode_id) {
            woke = entry.release(open_file_id);
            if entry.is_empty() {
                self.by_inode.remove(&inode_id);
            }
        }
        woke
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_flock_ops() {
        assert_eq!(
            decode_flock_op(LOCK_SH | LOCK_NB),
            Ok(DecodedFlock {
                action: FlockAction::Shared,
                nonblock: true
            })
        );
        assert_eq!(
            decode_flock_op(LOCK_EX),
            Ok(DecodedFlock {
                action: FlockAction::Exclusive,
                nonblock: false
            })
        );
        assert_eq!(
            decode_flock_op(LOCK_UN | LOCK_NB),
            Ok(DecodedFlock {
                action: FlockAction::Unlock,
                nonblock: true
            })
        );
        assert_eq!(decode_flock_op(0), Err(FlockError::InvalidValue));
        assert_eq!(
            decode_flock_op(LOCK_SH | LOCK_EX),
            Err(FlockError::InvalidValue)
        );
    }

    #[test]
    fn shared_exclusive_upgrade_downgrade_and_cleanup() {
        let mut tbl = FlockTable::<u64>::new();
        assert_eq!(
            tbl.try_acquire(10, 1, false),
            AcquireOutcome {
                acquired: true,
                wake_waiters: false
            }
        );
        assert!(tbl.try_acquire(10, 2, false).acquired);
        assert!(!tbl.try_acquire(10, 1, true).acquired);
        assert!(tbl.release_open_file(2));
        assert!(tbl.try_acquire(10, 1, true).acquired);
        assert!(!tbl.try_acquire(10, 3, false).acquired);

        let downgrade = tbl.try_acquire(10, 1, false);
        assert!(downgrade.acquired);
        assert!(downgrade.wake_waiters);
        assert!(tbl.try_acquire(10, 3, false).acquired);

        assert!(tbl.unlock(10, 1));
        assert!(tbl.release_open_file(3));
        assert_eq!(tbl.active_files(), 0);
        assert_eq!(tbl.active_inodes(), 0);
        assert!(!tbl.release_open_file(99));
    }

    #[test]
    fn rebind_and_mismatched_unlock_do_not_leak_ghost_locks() {
        let mut tbl = FlockTable::<u64>::new();
        assert!(tbl.try_acquire(10, 1, true).acquired);
        // Mismatched unlock must leave file 1's lock on inode 10 intact.
        assert!(!tbl.unlock(20, 1));
        assert!(!tbl.try_acquire(10, 2, true).acquired);

        // Rebinding file 1 to inode 20 must release inode 10 cleanly.
        assert!(tbl.try_acquire(20, 1, true).acquired);
        assert!(tbl.try_acquire(10, 2, true).acquired);
        assert_eq!(tbl.active_files(), 2);
        assert_eq!(tbl.active_inodes(), 2);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_decode_flock_op_total_and_exact() {
        let op: i32 = kani::any();
        let res = decode_flock_op(op);
        let stripped = op & !LOCK_NB;
        match stripped {
            LOCK_SH => assert!(matches!(
                res,
                Ok(DecodedFlock {
                    action: FlockAction::Shared,
                    ..
                })
            )),
            LOCK_EX => assert!(matches!(
                res,
                Ok(DecodedFlock {
                    action: FlockAction::Exclusive,
                    ..
                })
            )),
            LOCK_UN => assert!(matches!(
                res,
                Ok(DecodedFlock {
                    action: FlockAction::Unlock,
                    ..
                })
            )),
            _ => assert!(res.is_err()),
        }
    }
}
