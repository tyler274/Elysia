//! Lock-free atomic cross-CCD task migration slot coordinator checked under
//! Loom DPOR (`#![forbid(unsafe_code)]`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

const RT_LOCKED_BIT: u64 = 1u64 << 63;
const EPOCH_SHIFT: u32 = 48;
const EPOCH_MASK: u64 = 0x7FFFu64;
const CLUSTER_SHIFT: u32 = 32;
const CLUSTER_MASK: u64 = 0xFFFFu64;
const TASK_MASK: u64 = 0xFFFF_FFFFu64;

const fn pack(task_id: u32, cluster: u16, epoch: u16, rt_locked: bool) -> u64 {
    let lock = if rt_locked { RT_LOCKED_BIT } else { 0 };
    lock | (((epoch as u64) & EPOCH_MASK) << EPOCH_SHIFT)
        | (((cluster as u64) & CLUSTER_MASK) << CLUSTER_SHIFT)
        | (task_id as u64)
}

/// Atomic single-task ownership slot preventing double-placement, stale-epoch
/// ABA races, and opportunistic migration of Hard-RT locked tasks.
#[derive(Debug)]
pub struct CrossCcdSlot {
    state: AtomicU64,
}

impl CrossCcdSlot {
    /// Creates an empty unlocked slot at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Places `task_id` (`!= 0`) onto `cluster` if the slot is currently empty.
    pub fn try_place(&self, task_id: u32, cluster: u16, rt_locked: bool) -> bool {
        if task_id == 0 {
            return false;
        }
        let desired = pack(task_id, cluster, 1, rt_locked);
        self.state
            .compare_exchange(0, desired, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Attempts to migrate the resident task from `expected_cluster` at
    /// `expected_epoch` to `target_cluster`, advancing `epoch` by `1`.
    /// Fails closed if `RT_LOCKED_BIT` is set or epoch/cluster mismatches.
    pub fn try_migrate(
        &self,
        expected_cluster: u16,
        expected_epoch: u16,
        target_cluster: u16,
    ) -> Option<u16> {
        let cur = self.state.load(Ordering::Acquire);
        if (cur & RT_LOCKED_BIT) != 0 {
            return None;
        }
        let task_id = (cur & TASK_MASK) as u32;
        let cluster = ((cur >> CLUSTER_SHIFT) & CLUSTER_MASK) as u16;
        let epoch = ((cur >> EPOCH_SHIFT) & EPOCH_MASK) as u16;
        if task_id == 0 || cluster != expected_cluster || epoch != expected_epoch {
            return None;
        }
        let next_epoch = epoch.checked_add(1)?;
        if (next_epoch as u64) > EPOCH_MASK {
            return None;
        }
        let desired = pack(task_id, target_cluster, next_epoch, false);
        self.state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| next_epoch)
    }

    /// Permanently locks the currently resident task for Hard-RT execution so
    /// cross-CCD opportunistic migration is rejected.
    pub fn lock_rt(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & TASK_MASK) == 0 || (cur & RT_LOCKED_BIT) != 0 {
                return false;
            }
            let desired = cur | RT_LOCKED_BIT;
            match self.state.compare_exchange_weak(
                cur,
                desired,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Reads `(task_id, cluster, epoch, rt_locked)` atomically.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u16, u16, bool) {
        let cur = self.state.load(Ordering::Acquire);
        (
            (cur & TASK_MASK) as u32,
            ((cur >> CLUSTER_SHIFT) & CLUSTER_MASK) as u16,
            ((cur >> EPOCH_SHIFT) & EPOCH_MASK) as u16,
            (cur & RT_LOCKED_BIT) != 0,
        )
    }
}

impl Default for CrossCcdSlot {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn migration_advances_epoch_and_rt_lock_blocks() {
        let slot = CrossCcdSlot::new();
        assert!(slot.try_place(7, 0, false));
        assert!(!slot.try_place(8, 1, false));
        assert_eq!(slot.try_migrate(0, 1, 1), Some(2));
        assert_eq!(slot.try_migrate(0, 1, 2), None);
        assert!(slot.lock_rt());
        assert_eq!(slot.try_migrate(1, 2, 0), None);
        assert_eq!(slot.snapshot(), (7, 1, 2, true));
    }
}
