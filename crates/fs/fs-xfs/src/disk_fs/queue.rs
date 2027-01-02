//! Bounded standalone write-batch container for atomic XFS transactions.
//!
//! `RootVolume` commit and optional `std` worker-thread queue wiring land in
//! Slice 8 (`DAB-3716`).

use super::XfsError;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, XfsError>;

/// Maximum queued write entries accepted in one [`WriteBatch`].
pub const MAX_BATCH_ENTRIES: usize = 4_096;
/// Maximum aggregate payload bytes accepted in one [`WriteBatch`] (16 MiB).
pub const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;

/// Validate entry count, file-offset range, and aggregate payload budget.
///
/// Returns the updated `total_bytes` on success without allocating.
pub const fn check_batch_budget(
    cur_entries: usize,
    cur_bytes: usize,
    add_bytes: usize,
    offset: u64,
) -> Result<usize> {
    if cur_entries >= MAX_BATCH_ENTRIES {
        return Err(XfsError::NoSpace);
    }
    if offset.checked_add(add_bytes as u64).is_none() {
        return Err(XfsError::Overflow);
    }
    let Some(next_bytes) = cur_bytes.checked_add(add_bytes) else {
        return Err(XfsError::Overflow);
    };
    if next_bytes > MAX_BATCH_BYTES {
        return Err(XfsError::NoSpace);
    }
    Ok(next_bytes)
}

/// An owned, bounded sequence of writes prepared for one atomic transaction.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct WriteBatch {
    entries: Vec<(u64, u64, Vec<u8>)>,
    total_bytes: usize,
}

impl WriteBatch {
    /// Construct an empty write batch.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            total_bytes: 0,
        }
    }

    /// Construct an empty write batch with fallible exact entry pre-allocation.
    pub fn with_capacity(entry_cap: usize) -> Result<Self> {
        if entry_cap > MAX_BATCH_ENTRIES {
            return Err(XfsError::NoSpace);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(entry_cap)
            .map_err(|_| XfsError::NoSpace)?;
        Ok(Self {
            entries,
            total_bytes: 0,
        })
    }

    /// Queue bytes without mutating the batch if any budget or overflow check fails.
    pub fn write(&mut self, ino: u64, offset: u64, data: Vec<u8>) -> Result<()> {
        let next_bytes =
            check_batch_budget(self.entries.len(), self.total_bytes, data.len(), offset)?;
        self.entries.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
        self.entries.push((ino, offset, data));
        self.total_bytes = next_bytes;
        Ok(())
    }

    /// Number of queued write entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no write entries are queued.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Aggregate payload bytes queued across all entries.
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Borrow the queued `(ino, offset, data)` entries in submission order.
    pub fn entries(&self) -> &[(u64, u64, Vec<u8>)] {
        &self.entries
    }

    /// Consume the batch and return its queued `(ino, offset, data)` entries.
    pub fn into_entries(self) -> Vec<(u64, u64, Vec<u8>)> {
        self.entries
    }

    /// Drop all queued entries and reset the aggregate byte counter.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_batch_basic_lifecycle_and_capacity() {
        let mut batch = WriteBatch::with_capacity(2).unwrap();
        assert!(batch.is_empty());
        assert_eq!(batch.total_bytes(), 0);
        batch.write(128, 0, alloc::vec![1, 2, 3]).unwrap();
        batch.write(128, 3, alloc::vec![4, 5]).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.total_bytes(), 5);
        assert_eq!(batch.entries()[0].1, 0);
        batch.clear();
        assert!(batch.is_empty());
        assert_eq!(batch.total_bytes(), 0);
        batch.write(129, 10, alloc::vec![9]).unwrap();
        let owned = batch.into_entries();
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0], (129, 10, alloc::vec![9]));
        assert_eq!(
            WriteBatch::with_capacity(MAX_BATCH_ENTRIES + 1).err(),
            Some(XfsError::NoSpace)
        );
    }

    #[test]
    fn write_batch_rejects_offset_overflow_and_byte_cap_atomically() {
        let mut batch = WriteBatch::new();
        assert_eq!(
            batch.write(128, u64::MAX, alloc::vec![1]),
            Err(XfsError::Overflow)
        );
        assert!(batch.is_empty());
        assert_eq!(
            check_batch_budget(0, MAX_BATCH_BYTES, 0, 0),
            Ok(MAX_BATCH_BYTES)
        );
        assert_eq!(
            check_batch_budget(0, MAX_BATCH_BYTES, 1, 0),
            Err(XfsError::NoSpace)
        );
        assert_eq!(
            check_batch_budget(0, usize::MAX, 1, 0),
            Err(XfsError::Overflow)
        );
        assert_eq!(
            check_batch_budget(MAX_BATCH_ENTRIES, 0, 0, 0),
            Err(XfsError::NoSpace)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_check_batch_budget_sound() {
        let cur_entries: usize = kani::any();
        let cur_bytes: usize = kani::any();
        let add_bytes: usize = kani::any();
        let offset: u64 = kani::any();
        let res = check_batch_budget(cur_entries, cur_bytes, add_bytes, offset);
        match res {
            Ok(next_bytes) => {
                assert!(cur_entries < MAX_BATCH_ENTRIES);
                assert!(offset.checked_add(add_bytes as u64).is_some());
                assert_eq!(cur_bytes.checked_add(add_bytes), Some(next_bytes));
                assert!(next_bytes <= MAX_BATCH_BYTES);
            }
            Err(XfsError::NoSpace) => {
                assert!(
                    cur_entries >= MAX_BATCH_ENTRIES
                        || cur_bytes
                            .checked_add(add_bytes)
                            .is_some_and(|n| n > MAX_BATCH_BYTES)
                );
            }
            Err(XfsError::Overflow) => {
                assert!(
                    offset.checked_add(add_bytes as u64).is_none()
                        || cur_bytes.checked_add(add_bytes).is_none()
                );
            }
            Err(err) => {
                assert!(err == XfsError::NoSpace || err == XfsError::Overflow);
            }
        }
    }
}
