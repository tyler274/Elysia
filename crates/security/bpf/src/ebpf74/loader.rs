//! Lock-free concurrent eBPF loader slot table for verification/load gating.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Slot is unused and ready to accept a program load request.
pub const SLOT_EMPTY: u8 = 0;
/// Slot is owned by exactly one active verifier worker.
pub const SLOT_VERIFYING: u8 = 1;
/// Program passed SCEV/`callx`/unwind/ML-DSA checks and awaits commit.
pub const SLOT_VERIFIED: u8 = 2;
/// Program loaded into the runtime (absorbing terminal state).
pub const SLOT_LOADED: u8 = 3;
/// Program rejected by verifier or PQ policy (absorbing terminal state).
pub const SLOT_REJECTED: u8 = 4;

/// Fixed-capacity lock-free loader slot state machine.
pub struct LoaderSlotTable<const N: usize> {
    slots: [AtomicU8; N],
}

impl<const N: usize> Default for LoaderSlotTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LoaderSlotTable<N> {
    /// Construct a new loader table with all slots [`SLOT_EMPTY`].
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU8::new(SLOT_EMPTY) }; N],
        }
    }

    /// Construct a new loader table under Loom with all slots [`SLOT_EMPTY`].
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicU8::new(SLOT_EMPTY)),
        }
    }

    /// Read the current raw state byte of slot `idx`, or `None` if out of bounds.
    #[must_use]
    pub fn raw(&self, idx: usize) -> Option<u8> {
        self.slots.get(idx).map(|s| s.load(Ordering::Acquire))
    }

    /// Atomically claim verification ownership (`SLOT_EMPTY -> SLOT_VERIFYING`).
    #[must_use]
    pub fn try_begin_verify(&self, idx: usize) -> bool {
        self.cas(idx, SLOT_EMPTY, SLOT_VERIFYING)
    }

    /// Transition a verifying slot to `SLOT_VERIFIED`.
    #[must_use]
    pub fn mark_verified(&self, idx: usize) -> bool {
        self.cas(idx, SLOT_VERIFYING, SLOT_VERIFIED)
    }

    /// Commit a verified program (`SLOT_VERIFIED -> SLOT_LOADED`).
    #[must_use]
    pub fn try_commit_load(&self, idx: usize) -> bool {
        self.cas(idx, SLOT_VERIFIED, SLOT_LOADED)
    }

    /// Reject a verifying or verified program into absorbing `SLOT_REJECTED`.
    ///
    /// Uses a single CAS loop so a concurrent `SLOT_VERIFYING -> SLOT_VERIFIED`
    /// transition can never drop a rejection and allow a subsequent commit.
    #[must_use]
    pub fn try_reject(&self, idx: usize) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if cur != SLOT_VERIFYING && cur != SLOT_VERIFIED {
                return false;
            }
            match slot.compare_exchange(cur, SLOT_REJECTED, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn cas(&self, idx: usize, expected: u8, next: u8) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}
