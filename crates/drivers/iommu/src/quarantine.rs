//! AMD-Vi IOMMU quarantine state machine for proprietary drivers (`DAB-383`).
//!
//! Enforces strict per-BDF isolation so a quarantined proprietary driver:
//! - receives a dedicated non-passthrough `domain_id`,
//! - can never map DMA pages overlapping kernel TCB, `PhiLia093`/VTL1 secret
//!   ranges, or another domain's private ranges,
//! - latches irreversibly into [`QuarantineState::Faulted`] on any IO page
//!   fault until explicit teardown, and
//! - cannot return revoked physical pages to the allocator until the matching
//!   `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_IOMMU_PAGES` completion-wait fence
//!   is acknowledged.

#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use elysia_core::PAGE_SIZE;
use pci::PciBdf;

use crate::amd_vi::PASSTHROUGH_DOMAIN_ID;

/// Maximum number of protected physical ranges tracked by [`ProtectedRegions`].
pub const MAX_PROTECTED_RANGES: usize = 64;

/// Maximum number of DMA mappings per quarantined domain.
pub const MAX_DOMAIN_MAPPINGS: usize = 256;

/// Errors returned by quarantine policy and state-machine transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineError {
    /// Reserved domain ID (`0` or [`PASSTHROUGH_DOMAIN_ID`]) is forbidden for quarantine.
    ForbiddenDomainId,
    /// Domain ID is already bound to another quarantined BDF (no sharing allowed).
    SharedDomainForbidden,
    /// Physical range or IOVA is empty, unaligned, or overflows `u64`.
    InvalidRange,
    /// Requested DMA physical range overlaps a kernel TCB, secret, or peer range.
    ProtectedRangeOverlap,
    /// Operation is illegal in the domain's current [`QuarantineState`].
    InvalidState(QuarantineState),
    /// Table capacity exceeded.
    CapacityExceeded,
    /// Completion-wait invalidation epoch does not match the pending revoke epoch.
    FenceEpochMismatch,
    /// Device BDF is not registered in the quarantine registry.
    UnknownDevice,
}

/// Lifecycle state of a quarantined PCIe device/domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineState {
    /// Device has not yet entered quarantine.
    Unbound,
    /// Reserved domain assigned; no DMA mappings installed yet.
    Quarantined,
    /// Strict isolated DMA domain active with non-overlapping mappings.
    Isolated,
    /// Absorbing fault state entered on IO page fault or boundary breach.
    Faulted,
    /// All DMA mappings cleared; awaiting completion-wait IOTLB fence ack.
    Revoking,
    /// Invalidation fence acknowledged; physical pages safe to reclaim.
    Revoked,
}

/// Half-open page-aligned physical address range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysRange {
    /// Inclusive start physical address (page-aligned).
    pub start: u64,
    /// Exclusive end physical address (page-aligned, `> start`).
    pub end: u64,
}

impl PhysRange {
    /// Constructs a validated page-aligned non-empty range from `start` and `len`.
    pub const fn from_start_len(start: u64, len: u64) -> Result<Self, QuarantineError> {
        let ps = PAGE_SIZE as u64;
        if len == 0 || (start & (ps - 1)) != 0 || (len & (ps - 1)) != 0 {
            return Err(QuarantineError::InvalidRange);
        }
        match start.checked_add(len) {
            Some(end) => Ok(Self { start, end }),
            None => Err(QuarantineError::InvalidRange),
        }
    }

    /// Returns `true` when `self` and `other` share at least one byte.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// One active DMA mapping inside a quarantined domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaMapping {
    /// Guest/device IOVA range.
    pub iova: PhysRange,
    /// Backing host physical range.
    pub pa: PhysRange,
    /// `true` if the device may write (IOMMU `IW`); `false` for read-only (`IR`).
    pub writable: bool,
}

/// Classification of a protected physical range excluded from quarantined DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedKind {
    /// Core kernel text, rodata, data, or stack.
    KernelTcb,
    /// `PhiLia093` / VSM / VTL1 secret or key material.
    FirmwareSecret,
    /// Private memory owned by another isolated domain.
    PeerDomain(u16),
}

/// Registry of physical ranges strictly excluded from quarantined driver DMA.
#[derive(Debug, Default)]
pub struct ProtectedRegions {
    entries: Vec<(PhysRange, ProtectedKind)>,
}

impl ProtectedRegions {
    /// Creates an empty registry.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Registers a protected physical range.
    pub fn add(&mut self, range: PhysRange, kind: ProtectedKind) -> Result<(), QuarantineError> {
        if self.entries.len() >= MAX_PROTECTED_RANGES {
            return Err(QuarantineError::CapacityExceeded);
        }
        self.entries.push((range, kind));
        Ok(())
    }

    /// Returns `Err(ProtectedRangeOverlap)` if `candidate` overlaps any protected
    /// range belonging to the kernel TCB, firmware secrets, or another domain.
    pub fn check_disjoint(
        &self,
        candidate: PhysRange,
        owner_domain: u16,
    ) -> Result<(), QuarantineError> {
        for &(range, kind) in &self.entries {
            if !candidate.overlaps(range) {
                continue;
            }
            match kind {
                ProtectedKind::PeerDomain(d) if d == owner_domain => {}
                _ => return Err(QuarantineError::ProtectedRangeOverlap),
            }
        }
        Ok(())
    }
}

/// Token emitted by [`QuarantineDomain::begin_revoke`] requiring completion-wait
/// IOTLB acknowledgement before backing physical pages may be reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingInvalidation {
    /// Quarantined domain ID whose `DTE` and IOTLB entries must be flushed.
    pub domain_id: u16,
    /// Monotonic invalidation fence epoch.
    pub epoch: u64,
}

/// Per-device AMD-Vi quarantine domain state machine.
#[derive(Debug)]
pub struct QuarantineDomain {
    bdf: PciBdf,
    domain_id: u16,
    state: QuarantineState,
    mappings: Vec<DmaMapping>,
    pending_reclaim: Vec<PhysRange>,
    fault_count: u64,
    last_fault_iova: Option<u64>,
    revoke_epoch: AtomicU64,
    acked_epoch: AtomicU64,
}

impl QuarantineDomain {
    /// Creates a new quarantined domain for `bdf` with a dedicated non-passthrough `domain_id`.
    pub fn new(bdf: PciBdf, domain_id: u16) -> Result<Self, QuarantineError> {
        if domain_id == 0 || domain_id == PASSTHROUGH_DOMAIN_ID {
            return Err(QuarantineError::ForbiddenDomainId);
        }
        Ok(Self {
            bdf,
            domain_id,
            state: QuarantineState::Quarantined,
            mappings: Vec::new(),
            pending_reclaim: Vec::new(),
            fault_count: 0,
            last_fault_iova: None,
            revoke_epoch: AtomicU64::new(0),
            acked_epoch: AtomicU64::new(0),
        })
    }

    /// Returns the owning PCIe BDF.
    #[inline]
    pub const fn bdf(&self) -> PciBdf {
        self.bdf
    }

    /// Returns the isolated AMD-Vi domain ID.
    #[inline]
    pub const fn domain_id(&self) -> u16 {
        self.domain_id
    }

    /// Returns the current lifecycle state.
    #[inline]
    pub const fn state(&self) -> QuarantineState {
        self.state
    }

    /// Returns the total number of latched IO page faults.
    #[inline]
    pub const fn fault_count(&self) -> u64 {
        self.fault_count
    }

    /// Returns the number of active DMA mappings.
    #[inline]
    pub fn mapping_count(&self) -> usize {
        self.mappings.len()
    }

    /// Returns `true` only when the latest invalidation fence has been acknowledged
    /// and backing pages are safe to return to the physical allocator.
    #[inline]
    pub fn pages_reclaimable(&self) -> bool {
        self.state == QuarantineState::Revoked
            && self.acked_epoch.load(Ordering::Acquire) >= self.revoke_epoch.load(Ordering::Acquire)
    }

    /// Installs a strictly isolated DMA mapping after verifying disjointness from
    /// all kernel TCB, firmware secret, and peer-domain ranges.
    pub fn map_dma_range(
        &mut self,
        iova: PhysRange,
        pa: PhysRange,
        writable: bool,
        protected: &ProtectedRegions,
    ) -> Result<(), QuarantineError> {
        if !matches!(
            self.state,
            QuarantineState::Quarantined | QuarantineState::Isolated
        ) {
            return Err(QuarantineError::InvalidState(self.state));
        }
        if (iova.end - iova.start) != (pa.end - pa.start) {
            return Err(QuarantineError::InvalidRange);
        }
        if self.mappings.len() >= MAX_DOMAIN_MAPPINGS {
            return Err(QuarantineError::CapacityExceeded);
        }
        protected.check_disjoint(pa, self.domain_id)?;
        for existing in &self.mappings {
            if existing.iova.overlaps(iova) || existing.pa.overlaps(pa) {
                return Err(QuarantineError::ProtectedRangeOverlap);
            }
        }
        self.mappings.push(DmaMapping { iova, pa, writable });
        self.state = QuarantineState::Isolated;
        Ok(())
    }

    /// Records an AMD-Vi `IO_PAGE_FAULT` and permanently latches the domain into
    /// [`QuarantineState::Faulted`] until teardown (`begin_revoke`).
    pub fn on_io_page_fault(&mut self, fault_iova: u64) {
        self.fault_count = self.fault_count.saturating_add(1);
        self.last_fault_iova = Some(fault_iova);
        if self.state != QuarantineState::Revoked {
            self.state = QuarantineState::Faulted;
        }
    }

    /// Clears all active DMA mappings, moves them to the pending-reclaim queue,
    /// advances the invalidation fence epoch, and enters [`QuarantineState::Revoking`].
    pub fn begin_revoke(&mut self) -> Result<PendingInvalidation, QuarantineError> {
        if matches!(
            self.state,
            QuarantineState::Revoking | QuarantineState::Revoked
        ) {
            return Err(QuarantineError::InvalidState(self.state));
        }
        for m in self.mappings.drain(..) {
            self.pending_reclaim.push(m.pa);
        }
        let next_epoch = self.revoke_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.state = QuarantineState::Revoking;
        Ok(PendingInvalidation {
            domain_id: self.domain_id,
            epoch: next_epoch,
        })
    }

    /// Acknowledges completion of `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_IOMMU_PAGES`
    /// for `epoch` and releases the reclaimed physical ranges.
    pub fn ack_invalidation_completion(
        &mut self,
        epoch: u64,
    ) -> Result<Vec<PhysRange>, QuarantineError> {
        if self.state != QuarantineState::Revoking {
            return Err(QuarantineError::InvalidState(self.state));
        }
        let required = self.revoke_epoch.load(Ordering::Acquire);
        if epoch != required {
            return Err(QuarantineError::FenceEpochMismatch);
        }
        self.acked_epoch.store(epoch, Ordering::Release);
        self.state = QuarantineState::Revoked;
        Ok(core::mem::take(&mut self.pending_reclaim))
    }
}

/// System-wide registry enforcing 1:1 domain ownership across quarantined BDFs.
#[derive(Debug, Default)]
pub struct QuarantineRegistry {
    by_bdf: BTreeMap<(u16, u8, u8, u8), QuarantineDomain>,
}

impl QuarantineRegistry {
    /// Creates an empty registry.
    pub const fn new() -> Self {
        Self {
            by_bdf: BTreeMap::new(),
        }
    }

    fn key(bdf: PciBdf) -> (u16, u8, u8, u8) {
        (bdf.segment, bdf.bus, bdf.device, bdf.function)
    }

    /// Registers a quarantined device with a strictly unique non-passthrough `domain_id`.
    pub fn register(&mut self, bdf: PciBdf, domain_id: u16) -> Result<(), QuarantineError> {
        if domain_id == 0 || domain_id == PASSTHROUGH_DOMAIN_ID {
            return Err(QuarantineError::ForbiddenDomainId);
        }
        if self.by_bdf.values().any(|d| d.domain_id == domain_id) {
            return Err(QuarantineError::SharedDomainForbidden);
        }
        let dom = QuarantineDomain::new(bdf, domain_id)?;
        self.by_bdf.insert(Self::key(bdf), dom);
        Ok(())
    }

    /// Looks up a quarantined device mutably by BDF.
    pub fn get_mut(&mut self, bdf: PciBdf) -> Result<&mut QuarantineDomain, QuarantineError> {
        self.by_bdf
            .get_mut(&Self::key(bdf))
            .ok_or(QuarantineError::UnknownDevice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bdf(dev: u8) -> PciBdf {
        PciBdf::new(0, 3, dev, 0).unwrap()
    }

    #[test]
    fn quarantine_rejects_passthrough_shared_and_protected_overlap() {
        let mut reg = QuarantineRegistry::new();
        assert_eq!(
            reg.register(bdf(1), PASSTHROUGH_DOMAIN_ID),
            Err(QuarantineError::ForbiddenDomainId)
        );
        assert_eq!(
            reg.register(bdf(1), 0),
            Err(QuarantineError::ForbiddenDomainId)
        );
        reg.register(bdf(1), 10).unwrap();
        assert_eq!(
            reg.register(bdf(2), 10),
            Err(QuarantineError::SharedDomainForbidden)
        );

        let mut protected = ProtectedRegions::new();
        let tcb = PhysRange::from_start_len(0x10_0000, 0x20_0000).unwrap();
        let secret = PhysRange::from_start_len(0x80_0000, 0x1000).unwrap();
        protected.add(tcb, ProtectedKind::KernelTcb).unwrap();
        protected
            .add(secret, ProtectedKind::FirmwareSecret)
            .unwrap();

        let dom = reg.get_mut(bdf(1)).unwrap();
        let bad_iova = PhysRange::from_start_len(0x1000, 0x1000).unwrap();
        assert_eq!(
            dom.map_dma_range(
                bad_iova,
                PhysRange::from_start_len(0x10_0000, 0x1000).unwrap(),
                true,
                &protected
            ),
            Err(QuarantineError::ProtectedRangeOverlap)
        );
        assert_eq!(
            dom.map_dma_range(bad_iova, secret, false, &protected),
            Err(QuarantineError::ProtectedRangeOverlap)
        );

        let good_pa = PhysRange::from_start_len(0x400_0000, 0x2000).unwrap();
        let good_iova = PhysRange::from_start_len(0x2000, 0x2000).unwrap();
        dom.map_dma_range(good_iova, good_pa, true, &protected)
            .unwrap();
        assert_eq!(dom.state(), QuarantineState::Isolated);
        assert_eq!(dom.mapping_count(), 1);
    }

    #[test]
    fn fault_is_absorbing_and_revoke_requires_fence_ack() {
        let protected = ProtectedRegions::new();
        let mut dom = QuarantineDomain::new(bdf(5), 42).unwrap();
        let pa = PhysRange::from_start_len(0x500_0000, 0x1000).unwrap();
        let iova = PhysRange::from_start_len(0x1000, 0x1000).unwrap();
        dom.map_dma_range(iova, pa, true, &protected).unwrap();

        dom.on_io_page_fault(0xDEAD_0000);
        assert_eq!(dom.state(), QuarantineState::Faulted);
        assert_eq!(dom.fault_count(), 1);

        let pa2 = PhysRange::from_start_len(0x500_2000, 0x1000).unwrap();
        let iova2 = PhysRange::from_start_len(0x3000, 0x1000).unwrap();
        assert_eq!(
            dom.map_dma_range(iova2, pa2, false, &protected),
            Err(QuarantineError::InvalidState(QuarantineState::Faulted))
        );

        let pending = dom.begin_revoke().unwrap();
        assert_eq!(pending.domain_id, 42);
        assert_eq!(pending.epoch, 1);
        assert_eq!(dom.mapping_count(), 0);
        assert!(!dom.pages_reclaimable());
        assert_eq!(
            dom.ack_invalidation_completion(99),
            Err(QuarantineError::FenceEpochMismatch)
        );
        assert!(!dom.pages_reclaimable());

        let reclaimed = dom.ack_invalidation_completion(pending.epoch).unwrap();
        assert_eq!(reclaimed, alloc::vec![pa]);
        assert!(dom.pages_reclaimable());
    }
}
