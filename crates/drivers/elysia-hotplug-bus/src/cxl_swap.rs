//! CXL memory hot-swap coordinator with strict IOMMU revocation before page
//! reuse (`DAB-1429`, `M23.2`).
//!
//! Composes directly with [`iommu::quarantine`] so CXL host-physical ranges
//! cannot be returned to the allocator or re-assigned until the owning
//! [`QuarantineDomain`] acknowledges its invalidation completion-wait fence.

use alloc::vec::Vec;

use iommu::quarantine::{
    PendingInvalidation, PhysRange, ProtectedRegions, QuarantineDomain, QuarantineError,
    QuarantineState,
};

/// Lifecycle state of a hot-swappable CXL memory region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CxlRegionState {
    /// Region offline and unmapped.
    Offline,
    /// Region undergoing capacity/alignment verification during hot-add.
    HotAdding,
    /// Region online and actively mapped through the IOMMU domain.
    Online,
    /// Region draining references before hot-remove.
    Draining,
    /// All active DMA mappings cleared; waiting for IOMMU invalidation fence ack.
    Revoking,
    /// Invalidation fence acknowledged; pages safe to return or re-assign.
    HotRemoved,
}

/// Errors emitted by [`CxlHotSwapCoordinator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CxlHotSwapError {
    /// Transition disallowed in current [`CxlRegionState`].
    InvalidState(CxlRegionState),
    /// Region overlap or invalid range detected.
    InvalidOrOverlappingRange,
    /// Attempted to reuse or free CXL memory before IOMMU revocation completed.
    BufferReuseBeforeRevoke,
    /// Underlying [`iommu::quarantine`] check failed.
    Iommu(QuarantineError),
}

/// Coordinates safe CXL memory hot-add / hot-remove against an isolated IOMMU domain.
#[derive(Clone, Debug)]
pub struct CxlHotSwapCoordinator {
    region: PhysRange,
    state: CxlRegionState,
    pending_fence: Option<PendingInvalidation>,
}

impl CxlHotSwapCoordinator {
    /// Creates a new offline coordinator for a validated page-aligned CXL range.
    #[must_use]
    pub const fn new(region: PhysRange) -> Self {
        Self {
            region,
            state: CxlRegionState::Offline,
            pending_fence: None,
        }
    }

    /// Returns the managed physical range.
    #[inline]
    #[must_use]
    pub const fn region(&self) -> PhysRange {
        self.region
    }

    /// Returns the current CXL hot-swap state.
    #[inline]
    #[must_use]
    pub const fn state(&self) -> CxlRegionState {
        self.state
    }

    /// Brings a CXL region online and installs its DMA mapping into `domain`.
    pub fn hot_add_and_map(
        &mut self,
        domain: &mut QuarantineDomain,
        iova: PhysRange,
        protected: &ProtectedRegions,
    ) -> Result<(), CxlHotSwapError> {
        if !matches!(
            self.state,
            CxlRegionState::Offline | CxlRegionState::HotRemoved
        ) {
            return Err(CxlHotSwapError::InvalidState(self.state));
        }
        if self.region.start >= self.region.end {
            return Err(CxlHotSwapError::InvalidOrOverlappingRange);
        }
        self.state = CxlRegionState::HotAdding;
        if let Err(err) = domain.map_dma_range(iova, self.region, true, protected) {
            self.state = CxlRegionState::Offline;
            return Err(CxlHotSwapError::Iommu(err));
        }
        self.state = CxlRegionState::Online;
        Ok(())
    }

    /// Begins graceful CXL memory drain (`Online -> Draining`).
    pub fn begin_drain(&mut self) -> Result<(), CxlHotSwapError> {
        if self.state != CxlRegionState::Online {
            return Err(CxlHotSwapError::InvalidState(self.state));
        }
        self.state = CxlRegionState::Draining;
        Ok(())
    }

    /// Clears all DMA mappings on `domain`, advances the IOMMU fence epoch, and
    /// transitions into [`CxlRegionState::Revoking`].
    pub fn begin_revoke(
        &mut self,
        domain: &mut QuarantineDomain,
    ) -> Result<PendingInvalidation, CxlHotSwapError> {
        if !matches!(
            self.state,
            CxlRegionState::Draining | CxlRegionState::Online
        ) {
            return Err(CxlHotSwapError::InvalidState(self.state));
        }
        let fence = domain.begin_revoke().map_err(CxlHotSwapError::Iommu)?;
        self.pending_fence = Some(fence);
        self.state = CxlRegionState::Revoking;
        Ok(fence)
    }

    /// Acknowledges completion of `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_IOMMU_PAGES`
    /// and returns the reclaimed physical ranges safe for allocator reuse.
    pub fn ack_revoke_and_remove(
        &mut self,
        domain: &mut QuarantineDomain,
        epoch: u64,
    ) -> Result<Vec<PhysRange>, CxlHotSwapError> {
        if self.state != CxlRegionState::Revoking {
            return Err(CxlHotSwapError::InvalidState(self.state));
        }
        let reclaimed = domain
            .ack_invalidation_completion(epoch)
            .map_err(CxlHotSwapError::Iommu)?;
        self.pending_fence = None;
        self.state = CxlRegionState::HotRemoved;
        Ok(reclaimed)
    }

    /// Verifies that the CXL region is fully revoked and safe to reuse.
    pub fn check_reusable(&self, domain: &QuarantineDomain) -> Result<(), CxlHotSwapError> {
        if self.state != CxlRegionState::HotRemoved
            || domain.state() != QuarantineState::Revoked
            || !domain.pages_reclaimable()
        {
            return Err(CxlHotSwapError::BufferReuseBeforeRevoke);
        }
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use pci::PciBdf;

    #[test]
    fn cxl_hot_swap_blocks_reuse_until_iommu_fence_ack() {
        let bdf = PciBdf::new(0, 0x20, 0x00, 0).unwrap();
        let mut domain = QuarantineDomain::new(bdf, 7).unwrap();
        let protected = ProtectedRegions::new();
        let region = PhysRange::from_start_len(0x1000_0000, 0x0010_0000).unwrap();
        let iova = PhysRange::from_start_len(0x2000_0000, 0x0010_0000).unwrap();

        let mut cxl = CxlHotSwapCoordinator::new(region);
        assert_eq!(
            cxl.check_reusable(&domain),
            Err(CxlHotSwapError::BufferReuseBeforeRevoke)
        );

        cxl.hot_add_and_map(&mut domain, iova, &protected).unwrap();
        assert_eq!(cxl.state(), CxlRegionState::Online);
        assert_eq!(
            cxl.check_reusable(&domain),
            Err(CxlHotSwapError::BufferReuseBeforeRevoke)
        );

        cxl.begin_drain().unwrap();
        let fence = cxl.begin_revoke(&mut domain).unwrap();
        assert_eq!(
            cxl.check_reusable(&domain),
            Err(CxlHotSwapError::BufferReuseBeforeRevoke)
        );
        assert_eq!(
            cxl.ack_revoke_and_remove(&mut domain, fence.epoch + 1),
            Err(CxlHotSwapError::Iommu(QuarantineError::FenceEpochMismatch))
        );
        let reclaimed = cxl.ack_revoke_and_remove(&mut domain, fence.epoch).unwrap();
        assert_eq!(reclaimed, alloc::vec![region]);
        assert_eq!(cxl.check_reusable(&domain), Ok(()));
    }
}
