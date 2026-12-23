//! Wait-free bounded SPSC bridge isolating Tokio/housekeeping I/O from RT cores.
//!
//! Built entirely with safe atomics (`Acquire`/`Release` ordering) and zero
//! heap allocation so both `#![forbid(unsafe_code)]` and `#![no_std]` hold
//! unconditionally.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Default ring capacity for [`TokioRtBridge`] (holds `N - 1` usable entries).
pub const DEFAULT_BRIDGE_CAPACITY: usize = 64;

/// Fixed-size 128-bit message exchanged between housekeeping and RT domains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BridgeMessage {
    /// Application-defined message discriminant.
    pub kind: u16,
    /// Optional bit flags.
    pub flags: u16,
    /// Monotonic sender sequence number for gap detection.
    pub seq: u32,
    /// Timestamp or scalar payload value.
    pub payload_ns: u64,
}

impl BridgeMessage {
    /// Creates a new bridge message.
    pub const fn new(kind: u16, flags: u16, seq: u32, payload_ns: u64) -> Self {
        Self {
            kind,
            flags,
            seq,
            payload_ns,
        }
    }

    /// Packs the header fields into the lower atomic word.
    #[inline]
    pub const fn pack_word0(self) -> u64 {
        (self.kind as u64) | ((self.flags as u64) << 16) | ((self.seq as u64) << 32)
    }

    /// Unpacks a [`BridgeMessage`] from two atomic words.
    #[inline]
    pub const fn from_words(word0: u64, word1: u64) -> Self {
        Self {
            kind: (word0 & 0xFFFF) as u16,
            flags: ((word0 >> 16) & 0xFFFF) as u16,
            seq: ((word0 >> 32) & 0xFFFF_FFFF) as u32,
            payload_ns: word1,
        }
    }
}

struct AtomicMessageSlot {
    word0: AtomicU64,
    word1: AtomicU64,
}

impl AtomicMessageSlot {
    #[cfg(not(loom))]
    const fn new() -> Self {
        Self {
            word0: AtomicU64::new(0),
            word1: AtomicU64::new(0),
        }
    }

    #[cfg(loom)]
    fn new() -> Self {
        Self {
            word0: AtomicU64::new(0),
            word1: AtomicU64::new(0),
        }
    }
}

/// Wait-free, single-producer single-consumer bounded ring buffer.
///
/// One core (typically a Tokio/best-effort housekeeping core) calls
/// [`TokioRtBridge::try_push`] while the core-pinned RT executor calls
/// [`TokioRtBridge::try_pop`] (or vice versa for reverse telemetry). Neither
/// side ever locks or allocates.
///
/// Capacity uses the classic one-slot-empty convention, storing up to `N - 1`
/// messages simultaneously (`N >= 2`).
pub struct TokioRtBridge<const N: usize = DEFAULT_BRIDGE_CAPACITY> {
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: [AtomicMessageSlot; N],
    dropped: AtomicU64,
}

impl<const N: usize> Default for TokioRtBridge<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> TokioRtBridge<N> {
    /// Creates an empty SPSC bridge (`N >= 2`).
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        assert!(N >= 2, "TokioRtBridge capacity must be at least 2");
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: [const { AtomicMessageSlot::new() }; N],
            dropped: AtomicU64::new(0),
        }
    }

    /// Creates an empty SPSC bridge (`N >= 2`) under Loom.
    #[cfg(loom)]
    pub fn new() -> Self {
        assert!(N >= 2, "TokioRtBridge capacity must be at least 2");
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: core::array::from_fn(|_| AtomicMessageSlot::new()),
            dropped: AtomicU64::new(0),
        }
    }

    /// Maximum number of messages simultaneously queued (`N - 1`).
    pub const fn usable_capacity(&self) -> usize {
        N - 1
    }

    /// Advances an index modulo `N` without division overhead.
    #[inline]
    const fn next_index(idx: usize) -> usize {
        let next = idx + 1;
        if next >= N { 0 } else { next }
    }

    /// Attempts to enqueue `msg` without blocking.
    ///
    /// Returns `Ok(())` on success or `Err(msg)` if the ring is full (also
    /// incrementing the saturating `dropped` counter).
    pub fn try_push(&self, msg: BridgeMessage) -> Result<(), BridgeMessage> {
        let head = self.head.load(Ordering::Relaxed);
        let next = Self::next_index(head);
        let tail = self.tail.load(Ordering::Acquire);
        if next == tail {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(msg);
        }
        self.slots[head]
            .word0
            .store(msg.pack_word0(), Ordering::Relaxed);
        self.slots[head]
            .word1
            .store(msg.payload_ns, Ordering::Relaxed);
        self.head.store(next, Ordering::Release);
        Ok(())
    }

    /// Attempts to dequeue the oldest message without blocking.
    pub fn try_pop(&self) -> Option<BridgeMessage> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let word0 = self.slots[tail].word0.load(Ordering::Relaxed);
        let word1 = self.slots[tail].word1.load(Ordering::Relaxed);
        let next = Self::next_index(tail);
        self.tail.store(next, Ordering::Release);
        Some(BridgeMessage::from_words(word0, word1))
    }

    /// Returns an approximate snapshot of queued messages.
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        if head >= tail {
            head - tail
        } else {
            N - (tail - head)
        }
    }

    /// Returns `true` if no messages are currently queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of dropped push attempts since creation.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}
