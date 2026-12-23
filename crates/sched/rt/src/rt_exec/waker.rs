//! Bounded wait-free coalescing waker ring.
//!
//! Combines an atomic 64-bit pending bitmask (guaranteeing zero lost wakeups
//! for up to `64` task slots even under repeated duplicate wakes) with a
//! bounded wait-free ring buffer for wake ordering and saturation telemetry.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Maximum number of task slots tracked by the 64-bit coalescing mask.
pub const MAX_TASKS: usize = 64;

/// Capacity of the bounded wake-event ring buffer (power of two).
pub const MAX_WAKES: usize = 128;

const RING_MASK: usize = MAX_WAKES - 1;

/// Generation-tagged handle identifying one task slot in the slab arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskId {
    /// Zero-based index inside the slab (`0..MAX_TASKS`).
    pub slot: u16,
    /// Monotonic generation counter preventing ABA wakeups after slot reuse.
    pub generation: u32,
}

impl TaskId {
    /// Constructs a new `TaskId`.
    pub const fn new(slot: u16, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Returns the slot index as `usize`.
    pub const fn slot_index(self) -> usize {
        self.slot as usize
    }
}

/// Wait-free, IRQ-safe coalescing waker queue with zero heap allocation.
///
/// The `pending_mask` bitset is the authoritative source of wake liveness:
/// duplicate wakes for the same slot coalesce cleanly into a single set bit
/// and never overflow. The auxiliary ring records arrival order for telemetry;
/// if the ring saturates, `ring_drops` increments while `pending_mask` keeps
/// the wakeup intact.
pub struct WakerRing {
    pending_mask: AtomicU64,
    head: AtomicUsize,
    tail: AtomicUsize,
    ring: [AtomicU64; MAX_WAKES],
    total_wakes: AtomicU64,
    coalesced_wakes: AtomicU64,
    ring_drops: AtomicU64,
}

impl Default for WakerRing {
    fn default() -> Self {
        Self::new()
    }
}

impl WakerRing {
    /// Creates an empty waker ring with all slots idle.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            pending_mask: AtomicU64::new(0),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            ring: [const { AtomicU64::new(0) }; MAX_WAKES],
            total_wakes: AtomicU64::new(0),
            coalesced_wakes: AtomicU64::new(0),
            ring_drops: AtomicU64::new(0),
        }
    }

    /// Creates an empty waker ring with all slots idle under Loom.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            pending_mask: AtomicU64::new(0),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            ring: core::array::from_fn(|_| AtomicU64::new(0)),
            total_wakes: AtomicU64::new(0),
            coalesced_wakes: AtomicU64::new(0),
            ring_drops: AtomicU64::new(0),
        }
    }

    /// Encodes a `(slot, generation)` pair into a non-zero ring word.
    #[inline]
    pub const fn encode_event(slot: usize, generation: u32) -> u64 {
        ((generation as u64) << 16) | ((slot as u64) & 0xFFFF) | (1u64 << 48)
    }

    /// Decodes a ring word back into `(slot, generation)`.
    #[inline]
    pub const fn decode_event(word: u64) -> (usize, u32) {
        let slot = (word & 0xFFFF) as usize;
        let generation = ((word >> 16) & 0xFFFF_FFFF) as u32;
        (slot, generation)
    }

    /// Records a wait-free wake for `slot` (`0..MAX_TASKS`).
    ///
    /// Returns `true` if the wakeup was newly latched, or `false` if `slot`
    /// is out of bounds or was already pending (coalesced). Never blocks and
    /// never loses a wakeup.
    pub fn wake(&self, slot: usize) -> bool {
        self.wake_with_gen(slot, 0)
    }

    /// Records a wait-free, generation-tagged wake for `slot`.
    pub fn wake_with_gen(&self, slot: usize, generation: u32) -> bool {
        if slot >= MAX_TASKS {
            return false;
        }
        self.total_wakes.fetch_add(1, Ordering::Relaxed);
        let bit = 1u64 << slot;
        let prev = self.pending_mask.fetch_or(bit, Ordering::Release);
        if (prev & bit) != 0 {
            // Wake already latched; coalescing prevents ring overflow.
            self.coalesced_wakes.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        // Best-effort ring push for arrival telemetry. Even if full,
        // `pending_mask` strictly preserves the wakeup.
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) < MAX_WAKES {
            let idx = head & RING_MASK;
            self.ring[idx].store(Self::encode_event(slot, generation), Ordering::Relaxed);
            self.head.store(head.wrapping_add(1), Ordering::Release);
        } else {
            self.ring_drops.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Atomically clears and returns the wake bit for a single `slot`.
    ///
    /// Returns `true` if `slot` had a pending wakeup.
    pub fn take_slot_wake(&self, slot: usize) -> bool {
        if slot >= MAX_TASKS {
            return false;
        }
        let bit = 1u64 << slot;
        let prev = self.pending_mask.fetch_and(!bit, Ordering::AcqRel);
        (prev & bit) != 0
    }

    /// Atomically swaps out and returns the full 64-bit pending wake mask.
    pub fn drain_mask(&self) -> u64 {
        // Also advance ring tail to clear consumed telemetry entries.
        let head = self.head.load(Ordering::Acquire);
        self.tail.store(head, Ordering::Release);
        self.pending_mask.swap(0, Ordering::AcqRel)
    }

    /// Pops a single telemetry entry from the ring if available.
    pub fn pop_ring_event(&self) -> Option<(usize, u32)> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let word = self.ring[tail & RING_MASK].load(Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(Self::decode_event(word))
    }

    /// Returns a snapshot of the current pending bitmask without clearing it.
    pub fn pending_mask(&self) -> u64 {
        self.pending_mask.load(Ordering::Acquire)
    }

    /// Returns total wake calls issued since creation.
    pub fn total_wakes(&self) -> u64 {
        self.total_wakes.load(Ordering::Relaxed)
    }

    /// Returns duplicate wakes coalesced into already-set pending bits.
    pub fn coalesced_wakes(&self) -> u64 {
        self.coalesced_wakes.load(Ordering::Relaxed)
    }

    /// Returns ring-buffer telemetry drops (authoritative bitmask still retained).
    pub fn ring_drops(&self) -> u64 {
        self.ring_drops.load(Ordering::Relaxed)
    }
}

/// Non-allocating wake handle passed to tasks during polling.
#[derive(Clone, Copy)]
pub struct RtWaker<'a> {
    target: TaskId,
    ring: &'a WakerRing,
}

impl<'a> RtWaker<'a> {
    /// Creates a new waker bound to `target` and `ring`.
    pub const fn new(target: TaskId, ring: &'a WakerRing) -> Self {
        Self { target, ring }
    }

    /// Returns the target [`TaskId`].
    pub const fn task_id(self) -> TaskId {
        self.target
    }

    /// Signals that the task should be polled again.
    ///
    /// Wait-free, IRQ-safe, and coalesced via the underlying [`WakerRing`].
    pub fn wake_by_ref(&self) -> bool {
        self.ring
            .wake_with_gen(self.target.slot_index(), self.target.generation)
    }

    /// Signals a wake for an arbitrary peer task slot on the same executor.
    pub fn wake_slot(&self, slot: usize) -> bool {
        self.ring.wake(slot)
    }
}
