//! GPUDirect RDMA (`dma-buf`) pinning and AMD-Vi revoke-before-free contract.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, Ordering};

/// Standard 4 KiB page alignment for GPUDirect DMA-BUF apertures.
pub const GPUDIRECT_PAGE_BYTES: u64 = 4096;

/// Lifecycle state of an exported GPUDirect RDMA region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpudirectState {
    /// Exported via `dma-buf`, not yet attached to RDMA device.
    Exported,
    /// Pinned and mapped into an AMD-Vi IOVA domain.
    Mapped,
    /// Revocation initiated; waiting for AMD-Vi IOTLB invalidation.
    Revoking,
    /// Unmapped and IOTLB-flushed; safe to free when `pin_count == 0`.
    Unmapped,
    /// Reclaimed.
    Freed,
}

/// Errors produced by [`GpudirectRegion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpudirectError {
    /// Invalid alignment, zero size, or address overflow.
    InvalidRange,
    /// Illegal lifecycle state transition.
    InvalidState,
    /// Active DMA pins prevent unmap/reclaim.
    StillPinned,
    /// AMD-Vi IOTLB flush must complete before freeing GPU memory.
    RevokeRequired,
}

/// Validated GPUDirect RDMA region enforcing AMD-Vi revoke-before-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpudirectRegion {
    /// GPU physical base address (4 KiB aligned).
    pub gpu_phys_base: u64,
    /// AMD-Vi mapped IOVA base address (4 KiB aligned).
    pub iova_base: u64,
    /// Region length in bytes (non-zero, 4 KiB aligned).
    pub size_bytes: u64,
    /// AMD-Vi protection domain ID.
    pub domain_id: u16,
    /// Active in-flight RDMA MR/WQE pin count.
    pub pin_count: u32,
    /// Monotonic AMD-Vi invalidation epoch.
    pub iommu_epoch: u64,
    /// Recorded epoch at which IOTLB invalidation completed.
    pub flushed_epoch: Option<u64>,
    /// Current lifecycle state.
    pub state: GpudirectState,
}

impl GpudirectRegion {
    /// Creates an exported GPUDirect region after validating alignment and overflow.
    pub const fn new(
        gpu_phys_base: u64,
        iova_base: u64,
        size_bytes: u64,
        domain_id: u16,
    ) -> Result<Self, GpudirectError> {
        if size_bytes == 0 || gpu_phys_base == 0 || iova_base == 0 {
            return Err(GpudirectError::InvalidRange);
        }
        let mask = GPUDIRECT_PAGE_BYTES - 1;
        if (gpu_phys_base & mask) != 0 || (iova_base & mask) != 0 || (size_bytes & mask) != 0 {
            return Err(GpudirectError::InvalidRange);
        }
        if gpu_phys_base.checked_add(size_bytes).is_none()
            || iova_base.checked_add(size_bytes).is_none()
        {
            return Err(GpudirectError::InvalidRange);
        }
        Ok(Self {
            gpu_phys_base,
            iova_base,
            size_bytes,
            domain_id,
            pin_count: 0,
            iommu_epoch: 1,
            flushed_epoch: None,
            state: GpudirectState::Exported,
        })
    }

    /// Maps the region into the AMD-Vi domain (`Exported -> Mapped`).
    pub fn map_iommu(&mut self) -> Result<(), GpudirectError> {
        if self.state != GpudirectState::Exported {
            return Err(GpudirectError::InvalidState);
        }
        self.state = GpudirectState::Mapped;
        Ok(())
    }

    /// Adds a DMA pin while mapped.
    pub fn pin(&mut self) -> Result<u32, GpudirectError> {
        if self.state != GpudirectState::Mapped {
            return Err(GpudirectError::InvalidState);
        }
        self.pin_count = self
            .pin_count
            .checked_add(1)
            .ok_or(GpudirectError::InvalidRange)?;
        Ok(self.pin_count)
    }

    /// Releases a DMA pin.
    pub fn unpin(&mut self) -> Result<u32, GpudirectError> {
        if self.pin_count == 0 {
            return Err(GpudirectError::InvalidState);
        }
        self.pin_count -= 1;
        Ok(self.pin_count)
    }

    /// Starts revocation (`Mapped -> Revoking`), advancing `iommu_epoch`.
    pub fn begin_revoke(&mut self) -> Result<u64, GpudirectError> {
        if self.state != GpudirectState::Mapped {
            return Err(GpudirectError::InvalidState);
        }
        let next_epoch = self
            .iommu_epoch
            .checked_add(1)
            .ok_or(GpudirectError::InvalidRange)?;
        self.iommu_epoch = next_epoch;
        self.flushed_epoch = None;
        self.state = GpudirectState::Revoking;
        Ok(next_epoch)
    }

    /// Records completion of AMD-Vi IOTLB invalidation for `epoch`.
    pub fn complete_iotlb_flush(&mut self, epoch: u64) -> Result<(), GpudirectError> {
        if self.state != GpudirectState::Revoking || epoch != self.iommu_epoch {
            return Err(GpudirectError::InvalidState);
        }
        if self.pin_count != 0 {
            return Err(GpudirectError::StillPinned);
        }
        self.flushed_epoch = Some(epoch);
        self.state = GpudirectState::Unmapped;
        Ok(())
    }

    /// Reclaims backing GPU memory strictly after revoke + IOTLB flush + unpin.
    pub fn free_backing(&mut self) -> Result<(), GpudirectError> {
        if self.pin_count != 0 {
            return Err(GpudirectError::StillPinned);
        }
        if self.state != GpudirectState::Unmapped || self.flushed_epoch != Some(self.iommu_epoch) {
            return Err(GpudirectError::RevokeRequired);
        }
        self.state = GpudirectState::Freed;
        Ok(())
    }
}

/// Lock-free fence ensuring backing reclaim observes completed IOTLB flush.
pub struct AtomicRevokeLatch {
    flushed: AtomicBool,
}

impl Default for AtomicRevokeLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicRevokeLatch {
    /// Creates an unflushed latch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            flushed: AtomicBool::new(false),
        }
    }

    /// Marks the AMD-Vi IOTLB flush complete (`Release`).
    pub fn signal_flushed(&self) {
        self.flushed.store(true, Ordering::Release);
    }

    /// Returns `true` only once the IOTLB flush has been published (`Acquire`).
    #[must_use]
    pub fn can_free(&self) -> bool {
        self.flushed.load(Ordering::Acquire)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn gpudirect_enforces_pin_and_revoke_before_free() {
        let mut reg = GpudirectRegion::new(0x10_0000, 0x20_0000, 8192, 7).unwrap();
        assert_eq!(reg.free_backing(), Err(GpudirectError::RevokeRequired));
        reg.map_iommu().unwrap();
        assert_eq!(reg.pin(), Ok(1));
        assert_eq!(reg.free_backing(), Err(GpudirectError::StillPinned));
        let epoch = reg.begin_revoke().unwrap();
        assert_eq!(
            reg.complete_iotlb_flush(epoch),
            Err(GpudirectError::StillPinned)
        );
        assert_eq!(reg.unpin(), Ok(0));
        assert_eq!(
            reg.complete_iotlb_flush(epoch - 1),
            Err(GpudirectError::InvalidState)
        );
        reg.complete_iotlb_flush(epoch).unwrap();
        assert_eq!(reg.free_backing(), Ok(()));
        assert_eq!(reg.state, GpudirectState::Freed);
    }
}
