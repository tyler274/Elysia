//! Lock-free `zsmalloc` handle-slot ownership and generation-counter coordinator
//! (`DAB-303`, `#![forbid(unsafe_code)]`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

const LIVE_BIT: u64 = 1u64 << 63;
const PIN_BIT: u64 = 1u64 << 62;
const GEN_MASK: u64 = 0xFFFF_FFFFu64;

/// Generation-tagged handle proving ownership of a live `zsmalloc` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabHandle {
    /// Monotonic generation tag assigned when the slot was allocated.
    pub generation: u32,
}

/// Errors returned by [`SlabSlot`] transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlabError {
    /// Slot is already live (double-allocation refused).
    AlreadyLive,
    /// Handle generation does not match or slot is already freed (UAF / double-free refused).
    StaleOrFreed,
    /// Slot is pinned by an active read/writeback/compress user (free refused).
    Pinned,
    /// Slot is already pinned.
    AlreadyPinned,
    /// Generation counter reached `u32::MAX` (fail-closed retirement).
    GenerationExhausted,
}

/// Single-slot lock-free ownership cell enforcing zero UAF, zero double-free,
/// and strict pin-before-free exclusion.
#[derive(Debug)]
pub struct SlabSlot {
    state: AtomicU64,
}

impl SlabSlot {
    /// Creates a new free slot at generation `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Allocates this slot and returns a fresh generation-tagged [`SlabHandle`].
    /// Fails closed if already live or if the generation counter is exhausted.
    pub fn try_alloc(&self) -> Result<SlabHandle, SlabError> {
        let cur = self.state.load(Ordering::Acquire);
        if (cur & LIVE_BIT) != 0 {
            return Err(SlabError::AlreadyLive);
        }
        let cur_gen = (cur & GEN_MASK) as u32;
        let next_gen = cur_gen
            .checked_add(1)
            .ok_or(SlabError::GenerationExhausted)?;
        let desired = LIVE_BIT | (next_gen as u64);
        match self
            .state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(SlabHandle {
                generation: next_gen,
            }),
            Err(_) => Err(SlabError::AlreadyLive),
        }
    }

    /// Pins a live slot matching `handle`, blocking concurrent [`try_free`](Self::try_free).
    pub fn try_pin(&self, handle: SlabHandle) -> Result<(), SlabError> {
        let cur = self.state.load(Ordering::Acquire);
        if (cur & LIVE_BIT) == 0 || (cur & GEN_MASK) as u32 != handle.generation {
            return Err(SlabError::StaleOrFreed);
        }
        if (cur & PIN_BIT) != 0 {
            return Err(SlabError::AlreadyPinned);
        }
        let desired = cur | PIN_BIT;
        match self
            .state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(_) => Err(SlabError::StaleOrFreed),
        }
    }

    /// Unpins a previously pinned live slot matching `handle`.
    pub fn unpin(&self, handle: SlabHandle) -> Result<(), SlabError> {
        let cur = self.state.load(Ordering::Acquire);
        if (cur & LIVE_BIT) == 0 || (cur & GEN_MASK) as u32 != handle.generation {
            return Err(SlabError::StaleOrFreed);
        }
        if (cur & PIN_BIT) == 0 {
            return Err(SlabError::StaleOrFreed);
        }
        let desired = cur & !PIN_BIT;
        match self
            .state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(_) => Err(SlabError::StaleOrFreed),
        }
    }

    /// Frees the slot iff it is live, unpinned, and matches `handle.generation`.
    pub fn try_free(&self, handle: SlabHandle) -> Result<(), SlabError> {
        let cur = self.state.load(Ordering::Acquire);
        if (cur & LIVE_BIT) == 0 || (cur & GEN_MASK) as u32 != handle.generation {
            return Err(SlabError::StaleOrFreed);
        }
        if (cur & PIN_BIT) != 0 {
            return Err(SlabError::Pinned);
        }
        let desired = handle.generation as u64;
        match self
            .state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(_) => Err(SlabError::Pinned),
        }
    }

    /// Returns `(live, pinned, generation)` atomically.
    #[must_use]
    pub fn snapshot(&self) -> (bool, bool, u32) {
        let cur = self.state.load(Ordering::Acquire);
        (
            (cur & LIVE_BIT) != 0,
            (cur & PIN_BIT) != 0,
            (cur & GEN_MASK) as u32,
        )
    }
}

impl Default for SlabSlot {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn slab_slot_blocks_uaf_double_free_and_pinned_free() {
        let slot = SlabSlot::new();
        let h1 = slot.try_alloc().unwrap();
        assert_eq!(h1.generation, 1);
        assert_eq!(slot.try_alloc(), Err(SlabError::AlreadyLive));
        assert!(slot.try_pin(h1).is_ok());
        assert_eq!(slot.try_free(h1), Err(SlabError::Pinned));
        assert!(slot.unpin(h1).is_ok());
        assert!(slot.try_free(h1).is_ok());
        assert_eq!(slot.try_free(h1), Err(SlabError::StaleOrFreed));
        let h2 = slot.try_alloc().unwrap();
        assert_eq!(h2.generation, 2);
        assert_eq!(slot.try_free(h1), Err(SlabError::StaleOrFreed));
        assert_eq!(slot.try_pin(h1), Err(SlabError::StaleOrFreed));
        assert!(slot.try_free(h2).is_ok());
    }
}
