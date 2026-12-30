//! Lock-free concurrent writeback, reclaim, and RT/`memfd_secret` opt-out table.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Base state: folio is resident and unpinned.
pub const STATE_RESIDENT: u8 = 0;
/// Base state: cold writeback is actively in flight.
pub const STATE_WRITEBACK: u8 = 1;
/// Base state: writeback completed; folio awaits free.
pub const STATE_WRITTEN: u8 = 2;
/// Base state: folio freed after writeback (terminal).
pub const STATE_FREED: u8 = 3;

/// High-bit opt-out latch marking an entry as RT-locked or `memfd_secret`.
pub const PIN_SECRET_RT: u8 = 0x80;

/// Fixed-capacity lock-free reclaim/writeback slot table with atomic RT opt-out.
pub struct ReclaimTable<const N: usize> {
    slots: [AtomicU8; N],
}

impl<const N: usize> Default for ReclaimTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ReclaimTable<N> {
    /// Construct a new table with all slots in [`STATE_RESIDENT`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU8::new(STATE_RESIDENT) }; N],
        }
    }

    /// Construct a new table under Loom with all slots in [`STATE_RESIDENT`].
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicU8::new(STATE_RESIDENT)),
        }
    }

    /// Read the raw encoded byte of slot `idx`, or `None` if out of bounds.
    #[must_use]
    pub fn raw(&self, idx: usize) -> Option<u8> {
        self.slots.get(idx).map(|s| s.load(Ordering::Acquire))
    }

    /// Atomically latch the RT/`memfd_secret` non-swappable opt-out bit.
    ///
    /// Succeeds strictly if the slot is currently `STATE_RESIDENT` (no
    /// in-flight writeback and not yet pinned or freed).
    #[must_use]
    pub fn opt_out_rt_or_secret(&self, idx: usize) -> bool {
        self.cas(idx, STATE_RESIDENT, STATE_RESIDENT | PIN_SECRET_RT)
    }

    /// Atomically transition a resident, unpinned slot into `STATE_WRITEBACK`.
    ///
    /// Fails closed if `PIN_SECRET_RT` is latched or the slot is not resident.
    #[must_use]
    pub fn try_start_writeback(&self, idx: usize) -> bool {
        self.cas(idx, STATE_RESIDENT, STATE_WRITEBACK)
    }

    /// Complete an active writeback (`STATE_WRITEBACK -> STATE_WRITTEN`).
    #[must_use]
    pub fn finish_writeback(&self, idx: usize) -> bool {
        self.cas(idx, STATE_WRITEBACK, STATE_WRITTEN)
    }

    /// Free a written-back slot (`STATE_WRITTEN -> STATE_FREED`).
    #[must_use]
    pub fn try_free(&self, idx: usize) -> bool {
        self.cas(idx, STATE_WRITTEN, STATE_FREED)
    }

    fn cas(&self, idx: usize, expected: u8, next: u8) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}
