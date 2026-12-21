//! `memfd_secret(2)` direct-map teardown state machine for Elysia.
//!
//! Models exact physical-frame lifecycle isolation:
//! `Present -> UnmappedDirect -> Scrubbed -> RestoredDirect`.
//! Guarantees:
//! - A secret frame must be removed from the kernel direct map before secret use.
//! - A frame can never be restored to the direct map without an explicit zero-scrub step.
//! - TLB shootdown generation advances monotonically on both unmap and restore transitions.

#![forbid(unsafe_code)]

use crate::SecurityError;

/// Direct-map residency state for one physical frame backing `memfd_secret(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectMapState {
    /// Mapped in the kernel direct map (not yet eligible for secret data).
    Present,
    /// Unmapped from the kernel direct map and safe for private secret storage.
    UnmappedDirect,
    /// Still unmapped from the direct map, zero-scrubbed and ready for restoration.
    Scrubbed,
    /// Restored back to the kernel direct map after explicit scrubbing.
    RestoredDirect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FrameEntry {
    pfn: u64,
    state: DirectMapState,
}

/// Bounded tracker enforcing safe `memfd_secret(2)` direct-map teardown and restoration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectMapTeardownTracker<const MAX_PFNS: usize = 32> {
    entries: [Option<FrameEntry>; MAX_PFNS],
    tlb_shootdown_gen: u64,
}

impl<const MAX_PFNS: usize> Default for DirectMapTeardownTracker<MAX_PFNS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PFNS: usize> DirectMapTeardownTracker<MAX_PFNS> {
    /// Creates an empty tracker with shootdown generation `0`.
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_PFNS],
            tlb_shootdown_gen: 0,
        }
    }

    /// Current monotonic TLB shootdown generation counter.
    #[inline]
    pub const fn tlb_shootdown_gen(&self) -> u64 {
        self.tlb_shootdown_gen
    }

    fn find_idx(&self, pfn: u64) -> Option<usize> {
        let mut i = 0;
        while i < MAX_PFNS {
            if let Some(e) = self.entries[i]
                && e.pfn == pfn
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Current direct-map state for `pfn`, if tracked.
    pub fn state_of(&self, pfn: u64) -> Option<DirectMapState> {
        let idx = self.find_idx(pfn)?;
        self.entries[idx].map(|e| e.state)
    }

    /// Registers a `Present` frame and removes it from the kernel direct map.
    pub fn teardown_direct_map(&mut self, pfn: u64) -> Result<(), SecurityError> {
        if let Some(idx) = self.find_idx(pfn) {
            let entry = self.entries[idx].as_mut().ok_or(SecurityError::Einval)?;
            if entry.state != DirectMapState::Present
                && entry.state != DirectMapState::RestoredDirect
            {
                return Err(SecurityError::Eperm);
            }
            entry.state = DirectMapState::UnmappedDirect;
            self.tlb_shootdown_gen = self.tlb_shootdown_gen.saturating_add(1);
            return Ok(());
        }
        let mut i = 0;
        while i < MAX_PFNS {
            if self.entries[i].is_none() {
                self.entries[i] = Some(FrameEntry {
                    pfn,
                    state: DirectMapState::UnmappedDirect,
                });
                self.tlb_shootdown_gen = self.tlb_shootdown_gen.saturating_add(1);
                return Ok(());
            }
            i += 1;
        }
        Err(SecurityError::Einval)
    }

    /// Marks an unmapped secret frame as explicitly zero-scrubbed before release.
    pub fn mark_scrubbed(&mut self, pfn: u64) -> Result<(), SecurityError> {
        let idx = self.find_idx(pfn).ok_or(SecurityError::Einval)?;
        let entry = self.entries[idx].as_mut().ok_or(SecurityError::Einval)?;
        if entry.state != DirectMapState::UnmappedDirect {
            return Err(SecurityError::Eperm);
        }
        entry.state = DirectMapState::Scrubbed;
        Ok(())
    }

    /// Restores a previously scrubbed frame back to the kernel direct map.
    pub fn restore_direct_map(&mut self, pfn: u64) -> Result<(), SecurityError> {
        let idx = self.find_idx(pfn).ok_or(SecurityError::Einval)?;
        let entry = self.entries[idx].as_mut().ok_or(SecurityError::Einval)?;
        if entry.state != DirectMapState::Scrubbed {
            return Err(SecurityError::Eperm);
        }
        entry.state = DirectMapState::RestoredDirect;
        self.tlb_shootdown_gen = self.tlb_shootdown_gen.saturating_add(1);
        Ok(())
    }

    /// Returns `true` iff `pfn` is safely isolated from the kernel direct map.
    pub fn is_isolated(&self, pfn: u64) -> bool {
        matches!(
            self.state_of(pfn),
            Some(DirectMapState::UnmappedDirect | DirectMapState::Scrubbed)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_map_teardown_requires_scrub_before_restore() {
        let mut tracker = DirectMapTeardownTracker::<4>::new();
        tracker.teardown_direct_map(0x42).unwrap();
        assert!(tracker.is_isolated(0x42));
        assert_eq!(tracker.tlb_shootdown_gen(), 1);
        // Double teardown and restore-without-scrub fail closed.
        assert_eq!(tracker.teardown_direct_map(0x42), Err(SecurityError::Eperm));
        assert_eq!(tracker.restore_direct_map(0x42), Err(SecurityError::Eperm));

        tracker.mark_scrubbed(0x42).unwrap();
        assert!(tracker.is_isolated(0x42));
        tracker.restore_direct_map(0x42).unwrap();
        assert!(!tracker.is_isolated(0x42));
        assert_eq!(tracker.tlb_shootdown_gen(), 2);
    }
}
