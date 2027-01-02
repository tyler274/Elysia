//! Lock-free release/acquire boolean hint flag for skipping cold spinlocks.
//!
//! Intended to mirror a mutex-protected condition (such as "a queue is
//! non-empty" or "a recovery slot holds `Some`"). Writers update the flag
//! via [`Self::set`], [`Self::clear`], or [`Self::set_to`] **while holding the
//! owning lock** so no consumer can overwrite a concurrent producer's `true`
//! with `false`. Fast-path readers call [`Self::is_set`] without locking; on
//! `true` they acquire the owning lock and inspect the authoritative state.

use crate::sync_prim::{AtomicBool, Ordering};

/// Lock-free release/acquire hint mirroring whether protected state is active.
pub struct HintFlag(AtomicBool);

impl HintFlag {
    /// Creates a new hint flag initialized to `initial`.
    #[cfg(not(loom))]
    #[inline]
    pub const fn new(initial: bool) -> Self {
        Self(AtomicBool::new(initial))
    }

    /// Creates a new hint flag initialized to `initial`.
    #[cfg(loom)]
    #[inline]
    pub fn new(initial: bool) -> Self {
        Self(AtomicBool::new(initial))
    }

    /// Returns `true` if protected state may be active (`Acquire` load).
    #[inline]
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Publishes `value` with `Release` ordering (call while holding the lock).
    #[inline]
    pub fn set_to(&self, value: bool) {
        self.0.store(value, Ordering::Release);
    }

    /// Marks protected state as active with `Release` ordering.
    #[inline]
    pub fn set(&self) {
        self.set_to(true);
    }

    /// Marks protected state as inactive with `Release` ordering.
    #[inline]
    pub fn clear(&self) {
        self.set_to(false);
    }
}

impl Default for HintFlag {
    #[inline]
    fn default() -> Self {
        Self::new(false)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::HintFlag;

    #[test]
    fn hint_flag_state_transitions() {
        let flag = HintFlag::new(false);
        assert!(!flag.is_set());
        flag.set();
        assert!(flag.is_set());
        flag.set_to(false);
        assert!(!flag.is_set());
        flag.set_to(true);
        assert!(flag.is_set());
        flag.clear();
        assert!(!flag.is_set());
        assert!(!HintFlag::default().is_set());
    }
}
