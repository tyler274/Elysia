//! Zero-leak atomic `v4l2loopback` producer/consumer frame slot queue.
//!
//! Slot state transitions are strictly linear:
//! `Free (0) -> Writing (1) -> Ready (2) -> Reading (3) -> Free (0)`.

use crate::cyrene_av::sync::{AtomicU8, Ordering};

/// Slot state: available for producer claim.
pub const SLOT_FREE: u8 = 0;
/// Slot state: exclusively owned by producer during frame fill.
pub const SLOT_WRITING: u8 = 1;
/// Slot state: filled and waiting for consumer claim.
pub const SLOT_READY: u8 = 2;
/// Slot state: exclusively owned by consumer during frame read.
pub const SLOT_READING: u8 = 3;

/// Fixed-capacity zero-leak `v4l2loopback` frame slot ownership pool.
pub struct LoopbackFrameQueue<const N: usize> {
    states: [AtomicU8; N],
}

impl<const N: usize> Default for LoopbackFrameQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LoopbackFrameQueue<N> {
    /// Construct a queue with all `N` slots in `SLOT_FREE`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            states: core::array::from_fn(|_| AtomicU8::new(SLOT_FREE)),
        }
    }

    /// Fixed slot capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Claim a `SLOT_FREE` slot for writing (`Free -> Writing`).
    pub fn acquire_write(&self) -> Option<usize> {
        for (idx, cell) in self.states.iter().enumerate() {
            if cell
                .compare_exchange(SLOT_FREE, SLOT_WRITING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(idx);
            }
        }
        None
    }

    /// Publish a written slot for consumers (`Writing -> Ready`).
    pub fn commit_write(&self, idx: usize) -> bool {
        let Some(cell) = self.states.get(idx) else {
            return false;
        };
        cell.compare_exchange(
            SLOT_WRITING,
            SLOT_READY,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Claim a `SLOT_READY` slot for reading (`Ready -> Reading`).
    pub fn acquire_read(&self) -> Option<usize> {
        for (idx, cell) in self.states.iter().enumerate() {
            if cell
                .compare_exchange(
                    SLOT_READY,
                    SLOT_READING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Some(idx);
            }
        }
        None
    }

    /// Return a read slot to the pool (`Reading -> Free`); rejects double release.
    pub fn release_read(&self, idx: usize) -> bool {
        let Some(cell) = self.states.get(idx) else {
            return false;
        };
        cell.compare_exchange(SLOT_READING, SLOT_FREE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Inspect current state code for `idx`.
    #[must_use]
    pub fn state(&self, idx: usize) -> Option<u8> {
        self.states.get(idx).map(|c| c.load(Ordering::Acquire))
    }
}

#[cfg(all(test, not(target_os = "none"), not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn loopback_slot_lifecycle_rejects_double_release() {
        let q = LoopbackFrameQueue::<2>::new();
        assert!(!q.release_read(0));
        assert!(!q.commit_write(0));
        let w = q.acquire_write().unwrap();
        assert_eq!(q.state(w), Some(SLOT_WRITING));
        assert!(!q.release_read(w));
        assert!(q.commit_write(w));
        assert!(!q.commit_write(w));
        let r = q.acquire_read().unwrap();
        assert_eq!(r, w);
        assert!(q.release_read(r));
        assert!(!q.release_read(r));
        assert_eq!(q.state(r), Some(SLOT_FREE));
    }
}

#[cfg(loom)]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_two_producers_never_claim_same_slot() {
        loom::model(|| {
            let q = Arc::new(LoopbackFrameQueue::<1>::new());
            let q1 = Arc::clone(&q);
            let q2 = Arc::clone(&q);
            let t1 = thread::spawn(move || q1.acquire_write());
            let t2 = thread::spawn(move || q2.acquire_write());
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            let claimed = usize::from(r1.is_some()) + usize::from(r2.is_some());
            assert_eq!(claimed, 1);
        });
    }

    #[test]
    fn loom_producer_consumer_zero_leak_cycle() {
        loom::model(|| {
            let q = Arc::new(LoopbackFrameQueue::<1>::new());
            let prod = Arc::clone(&q);
            let t1 = thread::spawn(move || {
                let s = prod.acquire_write().unwrap();
                assert!(prod.commit_write(s));
            });
            let mut got = None;
            for _ in 0..2 {
                if let Some(s) = q.acquire_read() {
                    got = Some(s);
                    break;
                }
            }
            t1.join().unwrap();
            let slot = got.or_else(|| q.acquire_read()).unwrap();
            assert!(q.release_read(slot));
            assert_eq!(q.state(slot), Some(SLOT_FREE));
        });
    }
}
