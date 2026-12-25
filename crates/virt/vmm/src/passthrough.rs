//! Guest PCIe passthrough BAR slot and revoke-before-free fence tracker (`DAB-213`).
//!
//! Coordinates `vmm` guest physical address space (`NptSpace`) teardown with
//! AMD-Vi IOMMU invalidation completion fences so guest backing memory is never
//! freed while a passthrough PCIe device may still issue DMA against it.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::VmmError;
use crate::npt::{NPT_PAGE_SIZE, NptSpace};

/// Maximum number of passthrough BAR regions tracked per VM.
pub const MAX_PASSTHROUGH_BARS: usize = 32;

/// Lifecycle state for VM passthrough BAR teardown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassthroughState {
    /// Normal active operation; BARs may be mapped or unmapped.
    Active,
    /// All BARs unmapped; waiting for IOMMU invalidation completion-wait fence.
    Revoking,
    /// Invalidation fence acknowledged; guest RAM safe to free.
    Revoked,
}

/// One guest-mapped PCIe passthrough BAR window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassthroughBarSlot {
    /// Packed `(segment, bus, device, function)` identifier.
    pub bdf_key: u32,
    /// Guest physical base address (4 KiB aligned).
    pub guest_phys_addr: u64,
    /// Host physical base address (4 KiB aligned).
    pub host_phys_base: u64,
    /// Window length in bytes (non-zero, 4 KiB aligned).
    pub size: u64,
    /// `true` if the BAR is prefetchable.
    pub prefetchable: bool,
}

impl PassthroughBarSlot {
    /// Validates alignment and overflow freedom of the guest and host windows.
    pub const fn validate(&self) -> Result<(), VmmError> {
        if self.size == 0
            || (self.guest_phys_addr & (NPT_PAGE_SIZE - 1)) != 0
            || (self.host_phys_base & (NPT_PAGE_SIZE - 1)) != 0
            || (self.size & (NPT_PAGE_SIZE - 1)) != 0
        {
            return Err(VmmError::UnalignedOrEmpty);
        }
        if self.guest_phys_addr.checked_add(self.size).is_none()
            || self.host_phys_base.checked_add(self.size).is_none()
        {
            return Err(VmmError::AddressOverflow);
        }
        Ok(())
    }

    /// Returns `true` if guest physical windows overlap.
    #[inline]
    pub const fn guest_overlaps(&self, other: &Self) -> bool {
        let a_end = self.guest_phys_addr + self.size;
        let b_end = other.guest_phys_addr + other.size;
        self.guest_phys_addr < b_end && other.guest_phys_addr < a_end
    }

    /// Returns `true` if host physical windows overlap.
    #[inline]
    pub const fn host_overlaps(&self, other: &Self) -> bool {
        let a_end = self.host_phys_base + self.size;
        let b_end = other.host_phys_base + other.size;
        self.host_phys_base < b_end && other.host_phys_base < a_end
    }
}

/// Lock-free fence latch pairing a monotonic revoke epoch with completion ack.
pub struct PassthroughFenceLatch {
    packed: AtomicU64,
}

impl core::fmt::Debug for PassthroughFenceLatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (epoch, acked) = self.snapshot();
        f.debug_struct("PassthroughFenceLatch")
            .field("epoch", &epoch)
            .field("acked", &acked)
            .finish()
    }
}

impl PassthroughFenceLatch {
    /// Creates an unrevoked latch at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    /// Advances the revoke epoch and clears the `acked` bit atomically.
    pub fn begin_revoke(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let next_epoch = (cur >> 1).wrapping_add(1);
            let next = next_epoch << 1;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Acknowledges completion for exact `epoch`.
    pub fn ack_epoch(&self, epoch: u64) -> Result<(), VmmError> {
        let cur = self.packed.load(Ordering::Acquire);
        let required = cur >> 1;
        if epoch == 0 || epoch != required {
            return Err(VmmError::InvalidKvmArg);
        }
        let next = (required << 1) | 1;
        self.packed
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| VmmError::InvalidKvmArg)
    }

    /// Reads `(epoch, acked)` atomically without tearing.
    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        let raw = self.packed.load(Ordering::Acquire);
        (raw >> 1, (raw & 1) != 0)
    }

    /// Returns `true` only when a non-zero epoch has been acknowledged.
    #[must_use]
    pub fn is_safe_to_free(&self) -> bool {
        let (epoch, acked) = self.snapshot();
        epoch > 0 && acked
    }
}

impl Default for PassthroughFenceLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Tracks guest PCIe passthrough BAR mappings and enforces revoke-before-free.
#[derive(Debug)]
pub struct VmPassthroughTracker {
    domain_id: u16,
    state: PassthroughState,
    bars: Vec<PassthroughBarSlot>,
    fence: PassthroughFenceLatch,
}

impl VmPassthroughTracker {
    /// Creates a new tracker bound to a dedicated non-passthrough AMD-Vi `domain_id`.
    ///
    /// Rejects `domain_id == 0` and `domain_id == 1` (passthrough domain).
    pub fn new(domain_id: u16) -> Result<Self, VmmError> {
        if domain_id <= 1 {
            return Err(VmmError::InvalidKvmArg);
        }
        Ok(Self {
            domain_id,
            state: PassthroughState::Active,
            bars: Vec::new(),
            fence: PassthroughFenceLatch::new(),
        })
    }

    /// Returns the bound AMD-Vi domain ID.
    #[inline]
    pub const fn domain_id(&self) -> u16 {
        self.domain_id
    }

    /// Returns the current lifecycle state.
    #[inline]
    pub const fn state(&self) -> PassthroughState {
        self.state
    }

    /// Returns the number of active passthrough BAR mappings.
    #[inline]
    pub fn bar_count(&self) -> usize {
        self.bars.len()
    }

    /// Maps a passthrough BAR window ensuring alignment, overflow freedom, and
    /// disjointness from existing BARs and `npt_space` RAM slots.
    pub fn map_bar(
        &mut self,
        bar: PassthroughBarSlot,
        npt_space: &NptSpace,
    ) -> Result<(), VmmError> {
        if self.state != PassthroughState::Active {
            return Err(VmmError::InvalidKvmArg);
        }
        bar.validate()?;
        if self.bars.len() >= MAX_PASSTHROUGH_BARS {
            return Err(VmmError::SlotConflict);
        }
        // BAR GPA/HPA windows must not overlap any guest RAM slot in NPT.
        let bar_g_end = bar.guest_phys_addr + bar.size;
        let bar_h_end = bar.host_phys_base + bar.size;
        for slot in npt_space.slots() {
            let slot_g_end = slot.guest_phys_addr.saturating_add(slot.memory_size);
            let slot_h_end = slot.host_phys_base.saturating_add(slot.memory_size);
            let g_overlap = bar.guest_phys_addr < slot_g_end && slot.guest_phys_addr < bar_g_end;
            let h_overlap = bar.host_phys_base < slot_h_end && slot.host_phys_base < bar_h_end;
            if g_overlap || h_overlap {
                return Err(VmmError::SlotConflict);
            }
        }
        for existing in &self.bars {
            if existing.guest_overlaps(&bar) || existing.host_overlaps(&bar) {
                return Err(VmmError::SlotConflict);
            }
        }
        self.bars.push(bar);
        Ok(())
    }

    /// Unmaps all BARs belonging to `bdf_key`, returning the number removed.
    pub fn unmap_device_bars(&mut self, bdf_key: u32) -> usize {
        let before = self.bars.len();
        self.bars.retain(|b| b.bdf_key != bdf_key);
        before - self.bars.len()
    }

    /// Begins teardown once all BARs are unmapped, returning the required fence epoch.
    pub fn begin_destroy(&mut self) -> Result<u64, VmmError> {
        if self.state != PassthroughState::Active || !self.bars.is_empty() {
            return Err(VmmError::SlotConflict);
        }
        let epoch = self.fence.begin_revoke();
        self.state = PassthroughState::Revoking;
        Ok(epoch)
    }

    /// Acknowledges completion of the AMD-Vi invalidation fence for `epoch`.
    pub fn ack_iommu_fence(&mut self, epoch: u64) -> Result<(), VmmError> {
        if self.state != PassthroughState::Revoking {
            return Err(VmmError::InvalidKvmArg);
        }
        self.fence.ack_epoch(epoch)?;
        self.state = PassthroughState::Revoked;
        Ok(())
    }

    /// Returns `true` only after all BARs are unmapped and the AMD-Vi fence is acked.
    #[inline]
    pub fn can_free_guest_memory(&self) -> bool {
        self.state == PassthroughState::Revoked
            && self.bars.is_empty()
            && self.fence.is_safe_to_free()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::npt::NptSlot;

    #[test]
    fn passthrough_bar_disjointness_and_revoke_before_free() {
        assert_eq!(
            VmPassthroughTracker::new(0).unwrap_err(),
            VmmError::InvalidKvmArg
        );
        assert_eq!(
            VmPassthroughTracker::new(1).unwrap_err(),
            VmmError::InvalidKvmArg
        );

        let mut npt = NptSpace::new();
        npt.add_slot(NptSlot {
            slot_id: 0,
            guest_phys_addr: 0x10_0000,
            memory_size: 4 * NPT_PAGE_SIZE,
            host_phys_base: 0x8000_0000,
        })
        .unwrap();

        let mut tracker = VmPassthroughTracker::new(16).unwrap();
        let conflict_bar = PassthroughBarSlot {
            bdf_key: 0x0003_0100,
            guest_phys_addr: 0x10_0000,
            host_phys_base: 0xFE00_0000,
            size: NPT_PAGE_SIZE,
            prefetchable: false,
        };
        assert_eq!(
            tracker.map_bar(conflict_bar, &npt),
            Err(VmmError::SlotConflict)
        );

        let ok_bar = PassthroughBarSlot {
            bdf_key: 0x0003_0100,
            guest_phys_addr: 0xF000_0000,
            host_phys_base: 0xFE00_0000,
            size: 2 * NPT_PAGE_SIZE,
            prefetchable: true,
        };
        tracker.map_bar(ok_bar, &npt).unwrap();
        assert_eq!(tracker.bar_count(), 1);
        assert!(!tracker.can_free_guest_memory());
        assert_eq!(tracker.begin_destroy(), Err(VmmError::SlotConflict));

        assert_eq!(tracker.unmap_device_bars(0x0003_0100), 1);
        let epoch = tracker.begin_destroy().unwrap();
        assert!(!tracker.can_free_guest_memory());
        assert_eq!(
            tracker.ack_iommu_fence(epoch + 1),
            Err(VmmError::InvalidKvmArg)
        );
        tracker.ack_iommu_fence(epoch).unwrap();
        assert!(tracker.can_free_guest_memory());
    }
}
