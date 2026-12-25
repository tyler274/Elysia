//! Zero-leak atomic `v4l2loopback` producer/consumer frame slot queue.
//!
//! Slot state transitions are strictly linear:
//! `Free (0) -> Writing (1) -> Ready (2) -> Reading (3) -> Free (0)`.

use crate::cyrene_av::sync::{AtomicU8, AtomicU64, Ordering};

/// Slot state: available for producer claim.
pub const SLOT_FREE: u8 = 0;
/// Slot state: exclusively owned by producer during frame fill.
pub const SLOT_WRITING: u8 = 1;
/// Slot state: filled and waiting for consumer claim.
pub const SLOT_READY: u8 = 2;
/// Slot state: exclusively owned by consumer during frame read.
pub const SLOT_READING: u8 = 3;
/// Maximum 62-bit generation epoch stored alongside the 2-bit slot state in `AtomicU64`.
pub const SLOT_MAX_GEN: u64 = (1u64 << 62) - 1;

/// Generation-tagged ownership token for [`OwnedLoopbackQueue`], preventing ABA reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackSlotToken {
    /// Slot index inside `0..N`.
    pub idx: usize,
    /// Monotonic generation stamped when the producer claimed this slot.
    pub generation: u64,
}

#[inline]
const fn pack_slot(state: u8, generation: u64) -> u64 {
    ((state as u64) & 0x3) | (generation << 2)
}

#[inline]
const fn unpack_slot(raw: u64) -> (u8, u64) {
    ((raw & 0x3) as u8, raw >> 2)
}

/// Zero-copy `v4l2loopback` queue packing `(state: 2 bits, generation: 62 bits)` into one
/// [`AtomicU64`] per slot so stale tokens cannot commit or release a recycled slot (ABA-free).
pub struct OwnedLoopbackQueue<const N: usize> {
    slots: [AtomicU64; N],
}

impl<const N: usize> Default for OwnedLoopbackQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> OwnedLoopbackQueue<N> {
    /// Construct a queue with all `N` slots in `(SLOT_FREE, 0)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicU64::new(pack_slot(SLOT_FREE, 0))),
        }
    }

    /// Claim a free slot for writing, bumping its generation (`Free, g -> Writing, g + 1`).
    /// Retires the slot permanently once `g == SLOT_MAX_GEN` so generations never wrap.
    pub fn acquire_write(&self) -> Option<LoopbackSlotToken> {
        for (idx, cell) in self.slots.iter().enumerate() {
            let cur = cell.load(Ordering::Acquire);
            let (st, gen_id) = unpack_slot(cur);
            if st != SLOT_FREE || gen_id >= SLOT_MAX_GEN {
                continue;
            }
            let next_gen = gen_id + 1;
            let next = pack_slot(SLOT_WRITING, next_gen);
            if cell
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(LoopbackSlotToken {
                    idx,
                    generation: next_gen,
                });
            }
        }
        None
    }

    /// Publish a written slot using its exact producer token (`Writing, g -> Ready, g`).
    pub fn commit_write(&self, tok: LoopbackSlotToken) -> bool {
        if tok.generation == 0 || tok.generation > SLOT_MAX_GEN {
            return false;
        }
        let Some(cell) = self.slots.get(tok.idx) else {
            return false;
        };
        cell.compare_exchange(
            pack_slot(SLOT_WRITING, tok.generation),
            pack_slot(SLOT_READY, tok.generation),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Claim a ready slot for reading, preserving its generation token (`Ready, g -> Reading, g`).
    pub fn acquire_read(&self) -> Option<LoopbackSlotToken> {
        for (idx, cell) in self.slots.iter().enumerate() {
            let cur = cell.load(Ordering::Acquire);
            let (st, gen_id) = unpack_slot(cur);
            if st != SLOT_READY {
                continue;
            }
            let next = pack_slot(SLOT_READING, gen_id);
            if cell
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(LoopbackSlotToken {
                    idx,
                    generation: gen_id,
                });
            }
        }
        None
    }

    /// Release a read slot using its exact generation token (`Reading, g -> Free, g`).
    pub fn release_read(&self, tok: LoopbackSlotToken) -> bool {
        if tok.generation == 0 || tok.generation > SLOT_MAX_GEN {
            return false;
        }
        let Some(cell) = self.slots.get(tok.idx) else {
            return false;
        };
        cell.compare_exchange(
            pack_slot(SLOT_READING, tok.generation),
            pack_slot(SLOT_FREE, tok.generation),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Inspect current `(state, generation)` for `idx`.
    #[must_use]
    pub fn state_and_gen(&self, idx: usize) -> Option<(u8, u64)> {
        self.slots
            .get(idx)
            .map(|c| unpack_slot(c.load(Ordering::Acquire)))
    }
}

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

        // Generation-tagged OwnedLoopbackQueue rejects stale ABA tokens.
        let oq = OwnedLoopbackQueue::<1>::new();
        let t1 = oq.acquire_write().unwrap();
        assert_eq!(t1.generation, 1);
        // Forged zero or masked high-bit epoch tokens must never alias generation 1.
        assert!(!oq.commit_write(LoopbackSlotToken {
            idx: t1.idx,
            generation: 0,
        }));
        assert!(!oq.commit_write(LoopbackSlotToken {
            idx: t1.idx,
            generation: t1.generation | (1u64 << 62),
        }));
        assert!(oq.commit_write(t1));
        let r1 = oq.acquire_read().unwrap();
        assert_eq!(r1, t1);
        assert!(!oq.release_read(LoopbackSlotToken {
            idx: r1.idx,
            generation: 0,
        }));
        assert!(!oq.release_read(LoopbackSlotToken {
            idx: r1.idx,
            generation: r1.generation | (1u64 << 62),
        }));
        assert!(oq.release_read(r1));
        let t2 = oq.acquire_write().unwrap();
        assert_eq!(t2.generation, 2);
        // Stale token from generation 1 must fail to commit or release.
        assert!(!oq.commit_write(t1));
        assert!(!oq.release_read(r1));
        assert!(oq.commit_write(t2));
        let r2 = oq.acquire_read().unwrap();
        assert!(!oq.release_read(r1));
        assert!(oq.release_read(r2));
        assert_eq!(oq.state_and_gen(0), Some((SLOT_FREE, 2)));
    }
}

#[cfg(all(test, loom))]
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

    #[test]
    fn loom_owned_queue_two_producers_exclusive() {
        loom::model(|| {
            let q = Arc::new(OwnedLoopbackQueue::<1>::new());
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
    fn loom_owned_queue_rejects_stale_aba_release() {
        loom::model(|| {
            let q = Arc::new(OwnedLoopbackQueue::<1>::new());
            let w1 = q.acquire_write().unwrap();
            assert!(q.commit_write(w1));
            let r1 = q.acquire_read().unwrap();
            assert!(q.release_read(r1));
            let p = Arc::clone(&q);
            let t1 = thread::spawn(move || {
                let w2 = p.acquire_write().unwrap();
                assert!(w2.generation > r1.generation);
                assert!(p.commit_write(w2));
                w2
            });
            // Concurrent stale release using generation-1 token must always fail.
            assert!(!q.release_read(r1));
            let w2 = t1.join().unwrap();
            assert!(!q.commit_write(w1));
            let r2 = q.acquire_read().unwrap();
            assert_eq!(r2, w2);
            assert!(q.release_read(r2));
            assert_eq!(q.state_and_gen(0), Some((SLOT_FREE, 2)));
        });
    }
}
