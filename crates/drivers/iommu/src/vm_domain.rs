//! Per-VM AMD-Vi DMA domain binding for passthrough PCIe devices (`DAB-213`).
//!
//! Builds on [`crate::quarantine`] and enforces strict isolation and
//! revoke-before-free teardown for guest-assigned PCIe functions:
//! - every VM receives a unique non-passthrough AMD-Vi `domain_id`
//!   (`!= 0 && != PASSTHROUGH_DOMAIN_ID`),
//! - each PCIe BDF can be bound to at most one VM at a time,
//! - all guest RAM DMA mappings are page-aligned, non-overlapping, and disjoint
//!   from kernel TCB, firmware secret, and peer-domain ranges in
//!   [`ProtectedRegions`],
//! - any `IO_PAGE_FAULT` latches the VM domain into [`VmDomainState::Faulted`],
//!   blocking further binds and DMA mappings until teardown, and
//! - guest backing pages cannot be reclaimed until every passthrough device is
//!   detached AND the matching `INVALIDATE_DEVTAB_ENTRY` +
//!   `INVALIDATE_IOMMU_PAGES` completion-wait fence epoch is acknowledged.

#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, vec::Vec};
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use pci::PciBdf;

use crate::amd_vi::PASSTHROUGH_DOMAIN_ID;
use crate::quarantine::{
    DmaMapping, PendingInvalidation, PhysRange, ProtectedRegions, QuarantineError,
};

/// Maximum number of passthrough PCIe devices bound to a single VM domain.
pub const MAX_VM_PASSTHROUGH_DEVICES: usize = 32;

/// Maximum number of guest RAM DMA mappings tracked per VM domain.
pub const MAX_VM_DMA_MAPPINGS: usize = 256;

/// Opaque non-zero virtual-machine identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmId(pub u32);

impl VmId {
    /// Constructs a validated non-zero [`VmId`].
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Returns the underlying numeric VM identifier.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Lifecycle state of a per-VM AMD-Vi passthrough DMA domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmDomainState {
    /// Domain allocated with no devices or DMA mappings yet.
    Empty,
    /// Domain active with at least one bound device or guest RAM mapping.
    Active,
    /// Absorbing fault state entered on `IO_PAGE_FAULT` until teardown.
    Faulted,
    /// All devices detached and mappings cleared; waiting for IOTLB fence ack.
    Revoking,
    /// Completion-wait fence acknowledged; backing pages safe to reclaim.
    Revoked,
}

/// Errors returned by per-VM AMD-Vi domain management.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmDomainError {
    /// VM identifier `0` is reserved/invalid.
    InvalidVmId,
    /// Domain ID `0` or [`PASSTHROUGH_DOMAIN_ID`] cannot be used for a VM.
    ForbiddenDomainId,
    /// Another VM already owns the requested `domain_id`.
    SharedDomainForbidden,
    /// A VM domain with this [`VmId`] is already registered.
    VmAlreadyExists,
    /// Requested [`VmId`] is not registered.
    UnknownVm,
    /// PCIe BDF is already bound to this VM.
    DeviceAlreadyBound,
    /// PCIe BDF is already bound to a different VM.
    DeviceBoundToOtherVm,
    /// PCIe BDF is not currently bound to this VM.
    DeviceNotBound,
    /// Teardown attempted while passthrough devices remain attached.
    ActiveDevicesRemain(usize),
    /// VM removal attempted before teardown and fence acknowledgement completed.
    RevokeRequired,
    /// Operation is illegal in the domain's current [`VmDomainState`].
    InvalidState(VmDomainState),
    /// Completion-wait invalidation epoch did not match the pending revoke epoch.
    FenceEpochMismatch,
    /// Domain capacity exceeded.
    CapacityExceeded,
    /// Underlying range/overlap validation failed.
    Quarantine(QuarantineError),
}

impl From<QuarantineError> for VmDomainError {
    fn from(err: QuarantineError) -> Self {
        Self::Quarantine(err)
    }
}

/// Canonical sortable tuple key for a [`PciBdf`].
#[inline]
const fn bdf_key(bdf: PciBdf) -> (u16, u8, u8, u8) {
    (bdf.segment, bdf.bus, bdf.device, bdf.function)
}

/// Lock-free packed `(epoch, revoked)` latch enforcing revoke-before-free across CPUs.
///
/// Bit `0` indicates `revoked`, and bits `1..64` hold the monotonic invalidation epoch.
pub struct VmDmaEpochLatch {
    packed: AtomicU64,
}

impl core::fmt::Debug for VmDmaEpochLatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (epoch, revoked) = self.snapshot();
        f.debug_struct("VmDmaEpochLatch")
            .field("epoch", &epoch)
            .field("revoked", &revoked)
            .finish()
    }
}

impl VmDmaEpochLatch {
    /// Creates a new unrevoked latch at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    /// Advances the revoke epoch and clears the `revoked` bit atomically.
    ///
    /// Returns the new pending fence epoch that must be acknowledged before reclaim.
    pub fn begin_revoke(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let next_epoch = (cur >> 1).wrapping_add(1);
            let next = next_epoch << 1; // bit 0 cleared until ack matches
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Acknowledges completion of the invalidation fence for `epoch`.
    ///
    /// Succeeds only when `epoch` equals the current pending epoch.
    pub fn ack_epoch(&self, epoch: u64) -> Result<(), VmDomainError> {
        let cur = self.packed.load(Ordering::Acquire);
        let required = cur >> 1;
        if epoch == 0 || epoch != required {
            return Err(VmDomainError::FenceEpochMismatch);
        }
        let acked = (required << 1) | 1;
        self.packed
            .compare_exchange(cur, acked, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| VmDomainError::FenceEpochMismatch)
    }

    /// Reads `(epoch, revoked)` atomically without tearing.
    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        let raw = self.packed.load(Ordering::Acquire);
        (raw >> 1, (raw & 1) != 0)
    }

    /// Returns `true` only when the latest fence epoch has been acknowledged.
    #[must_use]
    pub fn is_reclaimable(&self) -> bool {
        let (epoch, revoked) = self.snapshot();
        epoch > 0 && revoked
    }
}

impl Default for VmDmaEpochLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates that `domain_id` is legal for an isolated guest VM domain.
#[inline]
pub const fn is_valid_vm_domain_id(domain_id: u16) -> bool {
    domain_id != 0 && domain_id != PASSTHROUGH_DOMAIN_ID
}

/// Per-VM AMD-Vi passthrough DMA domain binding multiple PCIe devices to one
/// isolated guest address space with strict revoke-before-free teardown.
#[derive(Debug)]
pub struct VmPassthroughDomain {
    vm_id: VmId,
    domain_id: u16,
    state: VmDomainState,
    attached_devices: Vec<(u16, u8, u8, u8)>,
    mappings: Vec<DmaMapping>,
    pending_reclaim: Vec<PhysRange>,
    fault_count: u64,
    last_fault: Option<(PciBdf, u64)>,
    latch: VmDmaEpochLatch,
}

impl VmPassthroughDomain {
    /// Creates an empty isolated VM passthrough domain.
    pub fn new(vm_id: VmId, domain_id: u16) -> Result<Self, VmDomainError> {
        if vm_id.0 == 0 {
            return Err(VmDomainError::InvalidVmId);
        }
        if !is_valid_vm_domain_id(domain_id) {
            return Err(VmDomainError::ForbiddenDomainId);
        }
        Ok(Self {
            vm_id,
            domain_id,
            state: VmDomainState::Empty,
            attached_devices: Vec::new(),
            mappings: Vec::new(),
            pending_reclaim: Vec::new(),
            fault_count: 0,
            last_fault: None,
            latch: VmDmaEpochLatch::new(),
        })
    }

    /// Returns the owning [`VmId`].
    #[inline]
    pub const fn vm_id(&self) -> VmId {
        self.vm_id
    }

    /// Returns the dedicated non-passthrough AMD-Vi domain ID.
    #[inline]
    pub const fn domain_id(&self) -> u16 {
        self.domain_id
    }

    /// Returns the current lifecycle state.
    #[inline]
    pub const fn state(&self) -> VmDomainState {
        self.state
    }

    /// Returns the number of currently attached passthrough devices.
    #[inline]
    pub fn attached_count(&self) -> usize {
        self.attached_devices.len()
    }

    /// Returns the number of active guest RAM DMA mappings.
    #[inline]
    pub fn mapping_count(&self) -> usize {
        self.mappings.len()
    }

    /// Returns the total latched `IO_PAGE_FAULT` count for this VM domain.
    #[inline]
    pub const fn fault_count(&self) -> u64 {
        self.fault_count
    }

    /// Returns `true` when backing guest RAM pages are safe to return to the allocator.
    #[inline]
    pub fn pages_reclaimable(&self) -> bool {
        self.state == VmDomainState::Revoked
            && self.attached_devices.is_empty()
            && self.mappings.is_empty()
            && self.latch.is_reclaimable()
    }

    /// Attaches a passthrough PCIe device to this VM domain.
    pub fn attach_device(&mut self, bdf: PciBdf) -> Result<(), VmDomainError> {
        if !matches!(self.state, VmDomainState::Empty | VmDomainState::Active) {
            return Err(VmDomainError::InvalidState(self.state));
        }
        let key = bdf_key(bdf);
        if self.attached_devices.contains(&key) {
            return Err(VmDomainError::DeviceAlreadyBound);
        }
        if self.attached_devices.len() >= MAX_VM_PASSTHROUGH_DEVICES {
            return Err(VmDomainError::CapacityExceeded);
        }
        self.attached_devices.push(key);
        self.state = VmDomainState::Active;
        Ok(())
    }

    /// Detaches a passthrough PCIe device from this VM domain.
    pub fn detach_device(&mut self, bdf: PciBdf) -> Result<(), VmDomainError> {
        if !matches!(self.state, VmDomainState::Active | VmDomainState::Faulted) {
            return Err(VmDomainError::InvalidState(self.state));
        }
        let key = bdf_key(bdf);
        let pos = self
            .attached_devices
            .iter()
            .position(|k| *k == key)
            .ok_or(VmDomainError::DeviceNotBound)?;
        self.attached_devices.swap_remove(pos);
        Ok(())
    }

    /// Maps a page-aligned guest RAM range (`gpa_iova -> hpa`) into this VM domain.
    pub fn map_guest_ram_range(
        &mut self,
        gpa_iova: PhysRange,
        hpa: PhysRange,
        writable: bool,
        protected: &ProtectedRegions,
    ) -> Result<(), VmDomainError> {
        if !matches!(self.state, VmDomainState::Empty | VmDomainState::Active) {
            return Err(VmDomainError::InvalidState(self.state));
        }
        if (gpa_iova.end - gpa_iova.start) != (hpa.end - hpa.start) {
            return Err(VmDomainError::Quarantine(QuarantineError::InvalidRange));
        }
        if self.mappings.len() >= MAX_VM_DMA_MAPPINGS {
            return Err(VmDomainError::CapacityExceeded);
        }
        protected.check_disjoint(hpa, self.domain_id)?;
        for existing in &self.mappings {
            if existing.iova.overlaps(gpa_iova) || existing.pa.overlaps(hpa) {
                return Err(VmDomainError::Quarantine(
                    QuarantineError::ProtectedRangeOverlap,
                ));
            }
        }
        self.mappings.push(DmaMapping {
            iova: gpa_iova,
            pa: hpa,
            writable,
        });
        self.state = VmDomainState::Active;
        Ok(())
    }

    /// Records an AMD-Vi `IO_PAGE_FAULT` and latches the domain into [`VmDomainState::Faulted`].
    pub fn on_io_page_fault(&mut self, bdf: PciBdf, fault_iova: u64) {
        self.fault_count = self.fault_count.saturating_add(1);
        self.last_fault = Some((bdf, fault_iova));
        if self.state != VmDomainState::Revoked {
            self.state = VmDomainState::Faulted;
        }
    }

    /// Begins strict revoke-before-free teardown once all devices are detached.
    ///
    /// Moves active mappings into the pending-reclaim queue and returns the
    /// [`PendingInvalidation`] token whose epoch must be acknowledged via
    /// [`Self::ack_teardown_fence`] before backing pages may be freed.
    pub fn begin_teardown(&mut self) -> Result<PendingInvalidation, VmDomainError> {
        if matches!(self.state, VmDomainState::Revoking | VmDomainState::Revoked) {
            return Err(VmDomainError::InvalidState(self.state));
        }
        if !self.attached_devices.is_empty() {
            return Err(VmDomainError::ActiveDevicesRemain(
                self.attached_devices.len(),
            ));
        }
        for m in self.mappings.drain(..) {
            self.pending_reclaim.push(m.pa);
        }
        let epoch = self.latch.begin_revoke();
        self.state = VmDomainState::Revoking;
        Ok(PendingInvalidation {
            domain_id: self.domain_id,
            epoch,
        })
    }

    /// Acknowledges completion of `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_IOMMU_PAGES`
    /// for `epoch`, transitions to [`VmDomainState::Revoked`], and releases the
    /// reclaimed physical ranges.
    pub fn ack_teardown_fence(&mut self, epoch: u64) -> Result<Vec<PhysRange>, VmDomainError> {
        if self.state != VmDomainState::Revoking {
            return Err(VmDomainError::InvalidState(self.state));
        }
        self.latch.ack_epoch(epoch)?;
        self.state = VmDomainState::Revoked;
        Ok(core::mem::take(&mut self.pending_reclaim))
    }
}

/// System-wide registry enforcing 1:1 `(VmId -> domain_id)` and `(PciBdf -> VmId)` ownership.
#[derive(Debug, Default)]
pub struct VmDomainRegistry {
    by_vm: BTreeMap<VmId, VmPassthroughDomain>,
    bdf_owner: BTreeMap<(u16, u8, u8, u8), VmId>,
}

impl VmDomainRegistry {
    /// Creates an empty VM domain registry.
    pub const fn new() -> Self {
        Self {
            by_vm: BTreeMap::new(),
            bdf_owner: BTreeMap::new(),
        }
    }

    /// Registers a new VM with a unique non-passthrough AMD-Vi `domain_id`.
    pub fn create_vm(&mut self, vm_id: VmId, domain_id: u16) -> Result<(), VmDomainError> {
        if vm_id.0 == 0 {
            return Err(VmDomainError::InvalidVmId);
        }
        if !is_valid_vm_domain_id(domain_id) {
            return Err(VmDomainError::ForbiddenDomainId);
        }
        if self.by_vm.contains_key(&vm_id) {
            return Err(VmDomainError::VmAlreadyExists);
        }
        if self.by_vm.values().any(|d| d.domain_id == domain_id) {
            return Err(VmDomainError::SharedDomainForbidden);
        }
        let dom = VmPassthroughDomain::new(vm_id, domain_id)?;
        self.by_vm.insert(vm_id, dom);
        Ok(())
    }

    /// Binds a passthrough PCIe device exclusively to `vm_id`.
    pub fn bind_device(&mut self, vm_id: VmId, bdf: PciBdf) -> Result<(), VmDomainError> {
        let key = bdf_key(bdf);
        if let Some(&owner) = self.bdf_owner.get(&key) {
            return if owner == vm_id {
                Err(VmDomainError::DeviceAlreadyBound)
            } else {
                Err(VmDomainError::DeviceBoundToOtherVm)
            };
        }
        let dom = self.by_vm.get_mut(&vm_id).ok_or(VmDomainError::UnknownVm)?;
        dom.attach_device(bdf)?;
        self.bdf_owner.insert(key, vm_id);
        Ok(())
    }

    /// Unbinds a passthrough PCIe device from `vm_id`.
    pub fn unbind_device(&mut self, vm_id: VmId, bdf: PciBdf) -> Result<(), VmDomainError> {
        let key = bdf_key(bdf);
        match self.bdf_owner.get(&key) {
            Some(&owner) if owner == vm_id => {}
            Some(_) => return Err(VmDomainError::DeviceBoundToOtherVm),
            None => return Err(VmDomainError::DeviceNotBound),
        }
        let dom = self.by_vm.get_mut(&vm_id).ok_or(VmDomainError::UnknownVm)?;
        dom.detach_device(bdf)?;
        self.bdf_owner.remove(&key);
        Ok(())
    }

    /// Looks up a VM domain mutably.
    pub fn get_mut(&mut self, vm_id: VmId) -> Result<&mut VmPassthroughDomain, VmDomainError> {
        self.by_vm.get_mut(&vm_id).ok_or(VmDomainError::UnknownVm)
    }

    /// Destroys a VM domain only after strict revoke-before-free completion.
    pub fn remove_revoked_vm(&mut self, vm_id: VmId) -> Result<(), VmDomainError> {
        let dom = self.by_vm.get(&vm_id).ok_or(VmDomainError::UnknownVm)?;
        if !dom.pages_reclaimable() {
            return Err(VmDomainError::RevokeRequired);
        }
        self.by_vm.remove(&vm_id);
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::quarantine::ProtectedKind;

    fn bdf(dev: u8) -> PciBdf {
        PciBdf::new(0, 4, dev, 0).unwrap()
    }

    #[test]
    fn vm_domain_exclusive_bind_and_protected_disjointness() {
        let mut reg = VmDomainRegistry::new();
        let vm1 = VmId::new(1).unwrap();
        let vm2 = VmId::new(2).unwrap();
        assert_eq!(VmId::new(0), None);
        assert_eq!(reg.create_vm(vm1, 0), Err(VmDomainError::ForbiddenDomainId));
        assert_eq!(
            reg.create_vm(vm1, PASSTHROUGH_DOMAIN_ID),
            Err(VmDomainError::ForbiddenDomainId)
        );
        reg.create_vm(vm1, 100).unwrap();
        assert_eq!(
            reg.create_vm(vm2, 100),
            Err(VmDomainError::SharedDomainForbidden)
        );
        reg.create_vm(vm2, 101).unwrap();

        reg.bind_device(vm1, bdf(1)).unwrap();
        assert_eq!(
            reg.bind_device(vm1, bdf(1)),
            Err(VmDomainError::DeviceAlreadyBound)
        );
        assert_eq!(
            reg.bind_device(vm2, bdf(1)),
            Err(VmDomainError::DeviceBoundToOtherVm)
        );

        let mut protected = ProtectedRegions::new();
        let tcb = PhysRange::from_start_len(0x10_0000, 0x10_0000).unwrap();
        protected.add(tcb, ProtectedKind::KernelTcb).unwrap();
        let gpa = PhysRange::from_start_len(0x20_0000, 0x2000).unwrap();
        let good_hpa = PhysRange::from_start_len(0x800_0000, 0x2000).unwrap();
        let dom1 = reg.get_mut(vm1).unwrap();
        assert!(matches!(
            dom1.map_guest_ram_range(
                gpa,
                PhysRange::from_start_len(0x10_0000, 0x2000).unwrap(),
                true,
                &protected
            ),
            Err(VmDomainError::Quarantine(
                QuarantineError::ProtectedRangeOverlap
            ))
        ));
        dom1.map_guest_ram_range(gpa, good_hpa, true, &protected)
            .unwrap();
        assert_eq!(dom1.mapping_count(), 1);
    }

    #[test]
    fn vm_domain_enforces_detach_and_fence_before_free() {
        let mut reg = VmDomainRegistry::new();
        let vm1 = VmId::new(7).unwrap();
        let protected = ProtectedRegions::new();
        reg.create_vm(vm1, 200).unwrap();
        reg.bind_device(vm1, bdf(2)).unwrap();

        let gpa = PhysRange::from_start_len(0x10_0000, 0x1000).unwrap();
        let hpa = PhysRange::from_start_len(0x900_0000, 0x1000).unwrap();
        reg.get_mut(vm1)
            .unwrap()
            .map_guest_ram_range(gpa, hpa, true, &protected)
            .unwrap();

        // Fault latches absorbing Faulted state until teardown.
        reg.get_mut(vm1).unwrap().on_io_page_fault(bdf(2), 0xBAD0);
        assert_eq!(reg.get_mut(vm1).unwrap().state(), VmDomainState::Faulted);
        assert!(matches!(
            reg.get_mut(vm1).unwrap().attach_device(bdf(3)),
            Err(VmDomainError::InvalidState(VmDomainState::Faulted))
        ));

        // Cannot tear down while device remains attached.
        assert_eq!(
            reg.get_mut(vm1).unwrap().begin_teardown(),
            Err(VmDomainError::ActiveDevicesRemain(1))
        );
        assert_eq!(
            reg.remove_revoked_vm(vm1),
            Err(VmDomainError::RevokeRequired)
        );

        // Detach -> begin_teardown -> reject stale epoch -> ack matching epoch -> remove.
        reg.unbind_device(vm1, bdf(2)).unwrap();
        let pending = reg.get_mut(vm1).unwrap().begin_teardown().unwrap();
        assert_eq!(pending.domain_id, 200);
        assert!(!reg.get_mut(vm1).unwrap().pages_reclaimable());
        assert_eq!(
            reg.get_mut(vm1)
                .unwrap()
                .ack_teardown_fence(pending.epoch + 1),
            Err(VmDomainError::FenceEpochMismatch)
        );
        let reclaimed = reg
            .get_mut(vm1)
            .unwrap()
            .ack_teardown_fence(pending.epoch)
            .unwrap();
        assert_eq!(reclaimed, alloc::vec![hpa]);
        assert!(reg.get_mut(vm1).unwrap().pages_reclaimable());
        reg.remove_revoked_vm(vm1).unwrap();
    }
}
