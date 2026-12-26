//! Lock-free ZFS ephemeral dataset auto-reaping pool and dataset name validator.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use super::ContainmentError;

/// Encoded slot state: available for allocation.
pub const DATASET_FREE: u8 = 0;
/// Encoded slot state: allocation claimed, dataset creation in progress.
pub const DATASET_ALLOCATING: u8 = 1;
/// Encoded slot state: ephemeral dataset mounted and active in a container.
pub const DATASET_MOUNTED: u8 = 2;
/// Encoded slot state: exclusive reap ownership claimed.
pub const DATASET_REAPING: u8 = 3;
/// Encoded slot state: dataset destroyed, ready for slot recycling.
pub const DATASET_REAPED: u8 = 4;

/// Maximum accepted ZFS ephemeral dataset name length in bytes.
pub const MAX_DATASET_NAME_LEN: usize = 128;

/// Typed lifecycle state for one ephemeral ZFS dataset slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatasetState {
    /// Slot is free and reusable.
    Free,
    /// Allocation claimed by exactly one spawn caller.
    Allocating,
    /// Ephemeral dataset created and mounted.
    Mounted,
    /// Destruction/reaping claimed by exactly one reaper caller.
    Reaping,
    /// Destroyed and awaiting slot recycling back to [`DatasetState::Free`].
    Reaped,
}

impl DatasetState {
    /// Decode a raw atomic byte into a [`DatasetState`].
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            DATASET_FREE => Self::Free,
            DATASET_ALLOCATING => Self::Allocating,
            DATASET_MOUNTED => Self::Mounted,
            DATASET_REAPING => Self::Reaping,
            _ => Self::Reaped,
        }
    }

    /// Encode this state as its raw atomic byte representation.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Free => DATASET_FREE,
            Self::Allocating => DATASET_ALLOCATING,
            Self::Mounted => DATASET_MOUNTED,
            Self::Reaping => DATASET_REAPING,
            Self::Reaped => DATASET_REAPED,
        }
    }

    /// Returns `true` iff transitioning from `self` to `next` is valid.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Free, Self::Allocating)
                | (Self::Allocating, Self::Mounted)
                | (Self::Allocating, Self::Reaping)
                | (Self::Mounted, Self::Reaping)
                | (Self::Reaping, Self::Reaped)
                | (Self::Reaped, Self::Free)
        )
    }
}

/// Point-in-time slot counts and monotonic reap accounting for [`DatasetPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolSummary {
    /// Slots in [`DatasetState::Free`].
    pub free: usize,
    /// Slots in [`DatasetState::Allocating`].
    pub allocating: usize,
    /// Slots in [`DatasetState::Mounted`].
    pub mounted: usize,
    /// Slots in [`DatasetState::Reaping`].
    pub reaping: usize,
    /// Slots in [`DatasetState::Reaped`].
    pub reaped_pending_recycle: usize,
    /// Cumulative number of completed dataset reaps.
    pub total_reaped: u32,
}

impl PoolSummary {
    /// Total number of slots represented in this summary.
    #[must_use]
    pub const fn total(self) -> usize {
        self.free + self.allocating + self.mounted + self.reaping + self.reaped_pending_recycle
    }

    /// Number of active (non-free) slots.
    #[must_use]
    pub const fn active(self) -> usize {
        self.allocating + self.mounted + self.reaping + self.reaped_pending_recycle
    }
}

/// Byte-slice ZFS ephemeral dataset name validator (`pool/child...`).
///
/// Rejects empty strings, lengths above [`MAX_DATASET_NAME_LEN`], missing `/`,
/// leading or trailing `/`, `//`, `..` traversal segments, and bytes outside
/// `[a-zA-Z0-9._:/-]`.
#[must_use]
pub fn validate_dataset_name_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_DATASET_NAME_LEN {
        return false;
    }
    if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut saw_slash = false;
    let mut prev_slash = false;
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let seg_len = i - seg_start;
            if seg_len == 0 {
                return false;
            }
            if seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.' {
                return false;
            }
            if i < bytes.len() {
                saw_slash = true;
                prev_slash = true;
            }
            seg_start = i + 1;
        } else {
            let b = bytes[i];
            let allowed =
                b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b':' || b == b'-';
            if !allowed {
                return false;
            }
            prev_slash = false;
        }
        i += 1;
    }
    saw_slash && !prev_slash
}

/// Validate a ZFS ephemeral dataset name string.
pub fn validate_dataset_name(name: &str) -> Result<(), ContainmentError> {
    if !validate_dataset_name_bytes(name.as_bytes()) {
        return Err(ContainmentError::InvalidDatasetName(
            "dataset name must be pool/child with safe ASCII characters and no '..'",
        ));
    }
    Ok(())
}

/// Fixed-capacity lock-free pool of ephemeral ZFS dataset lifecycle slots.
pub struct DatasetPool<const N: usize> {
    slots: [AtomicU8; N],
    total_reaped: AtomicU32,
}

impl<const N: usize> Default for DatasetPool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DatasetPool<N> {
    /// Construct a new pool with all slots [`DatasetState::Free`].
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU8::new(DATASET_FREE) }; N],
            total_reaped: AtomicU32::new(0),
        }
    }

    /// Construct a new pool under Loom with all slots [`DatasetState::Free`].
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicU8::new(DATASET_FREE)),
            total_reaped: AtomicU32::new(0),
        }
    }

    /// Number of slots in this pool.
    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` iff this pool has zero slots.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Read the current state of slot `idx`, or `None` if out of bounds.
    #[must_use]
    pub fn state(&self, idx: usize) -> Option<DatasetState> {
        self.slots
            .get(idx)
            .map(|s| DatasetState::from_raw(s.load(Ordering::Acquire)))
    }

    /// Atomically claim a free slot (`Free -> Allocating`).
    #[must_use]
    pub fn acquire(&self, idx: usize) -> bool {
        self.cas(idx, DATASET_FREE, DATASET_ALLOCATING)
    }

    /// Mark an allocating slot as mounted (`Allocating -> Mounted`).
    #[must_use]
    pub fn mark_mounted(&self, idx: usize) -> bool {
        self.cas(idx, DATASET_ALLOCATING, DATASET_MOUNTED)
    }

    /// Atomically claim exclusive reap ownership from either `Mounted` or
    /// `Allocating` (failed-spawn cleanup).
    ///
    /// Uses a single CAS loop so a concurrent `Allocating -> Mounted`
    /// transition can never skip reaping and leak an ephemeral dataset.
    #[must_use]
    pub fn begin_reap(&self, idx: usize) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if cur != DATASET_ALLOCATING && cur != DATASET_MOUNTED {
                return false;
            }
            match slot.compare_exchange(cur, DATASET_REAPING, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Complete destruction of a reaping slot (`Reaping -> Reaped`) and
    /// increment the cumulative reap counter.
    #[must_use]
    pub fn finish_reap(&self, idx: usize) -> bool {
        if self.cas(idx, DATASET_REAPING, DATASET_REAPED) {
            let _ = self.total_reaped.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    /// Recycle a reaped slot back to `Free` (`Reaped -> Free`).
    #[must_use]
    pub fn recycle(&self, idx: usize) -> bool {
        self.cas(idx, DATASET_REAPED, DATASET_FREE)
    }

    /// Acquire slot `idx` and return an auto-reaping RAII guard.
    #[must_use]
    pub fn acquire_guarded(&self, idx: usize) -> Option<EphemeralDatasetGuard<'_, N>> {
        if self.acquire(idx) {
            Some(EphemeralDatasetGuard {
                pool: self,
                idx,
                released: false,
            })
        } else {
            None
        }
    }

    /// Compute a point-in-time summary across all `N` slots.
    #[must_use]
    pub fn summary(&self) -> PoolSummary {
        let mut s = PoolSummary {
            total_reaped: self.total_reaped.load(Ordering::Acquire),
            ..PoolSummary::default()
        };
        for slot in &self.slots {
            match DatasetState::from_raw(slot.load(Ordering::Acquire)) {
                DatasetState::Free => s.free += 1,
                DatasetState::Allocating => s.allocating += 1,
                DatasetState::Mounted => s.mounted += 1,
                DatasetState::Reaping => s.reaping += 1,
                DatasetState::Reaped => s.reaped_pending_recycle += 1,
            }
        }
        s
    }

    fn cas(&self, idx: usize, expected: u8, next: u8) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// RAII guard that guarantees an acquired ephemeral dataset slot is reaped and
/// recycled back to [`DatasetState::Free`] on drop (including early return or
/// unwind).
pub struct EphemeralDatasetGuard<'a, const N: usize> {
    pool: &'a DatasetPool<N>,
    idx: usize,
    released: bool,
}

impl<const N: usize> EphemeralDatasetGuard<'_, N> {
    /// Index of the owned dataset slot.
    #[must_use]
    pub const fn slot(&self) -> usize {
        self.idx
    }

    /// Transition the owned slot from `Allocating` to `Mounted`.
    #[must_use]
    pub fn mark_mounted(&self) -> bool {
        self.pool.mark_mounted(self.idx)
    }

    /// Explicitly reap and recycle the owned dataset slot now.
    pub fn reap_now(mut self) {
        self.reap_inner();
    }

    fn reap_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if self.pool.begin_reap(self.idx) {
            let _ = self.pool.finish_reap(self.idx);
        }
        let _ = self.pool.recycle(self.idx);
    }
}

impl<const N: usize> Drop for EphemeralDatasetGuard<'_, N> {
    fn drop(&mut self) {
        self.reap_inner();
    }
}
