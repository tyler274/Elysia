//! PR/DFX slot reservation, IOMMU region binding, preemption, and rollback
//! coordinator composing [`elysia_fpga_mgr`] and [`elysia_hotplug_bus`].

use crate::transport::{TransportError, TransportOps};
use elysia_fpga_mgr::manager::{
    FpgaError, IommuPrRegion, pr_regions_overlap, validate_pr_iova_range,
};
use elysia_hotplug_bus::latch::HotplugLatchState;

/// Maximum number of PR/DFX accelerator slots managed per FPGA fabric.
pub const MAX_PR_SLOTS: usize = 8;

/// Maximum allowed capability lease duration in monotonic ticks.
pub const MAX_LEASE_TICKS: u64 = 60_000;

/// Lifecycle state of one PR/DFX accelerator slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotState {
    /// Slot empty and unleased.
    Empty = 0,
    /// Slot reserved with an IOMMU PR region bound; bridge decoupled.
    Reserved = 1,
    /// Bitstream reconfiguration actively executing with decoupler asserted.
    Programming = 2,
    /// Verified accelerator core active with active capability lease.
    Active = 3,
    /// Preempting active tenant (bridge decoupled, DMA quiescing).
    Preempting = 4,
    /// Fail-closed faulted state (requires explicit rollback/reset).
    Faulted = 5,
}

/// Active capability lease bound to one PR/DFX slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotLease {
    /// Slot index in `0..MAX_PR_SLOTS`.
    pub slot_id: u8,
    /// Non-zero tenant identifier holding the lease.
    pub tenant_id: u32,
    /// Non-zero IOMMU domain ID enforcing DMA isolation.
    pub domain_id: u32,
    /// Scheduling priority (`0` lowest, `u8::MAX` highest).
    pub priority: u8,
    /// Monotonic lease generation token.
    pub generation: u64,
    /// Expiration timestamp in monotonic ticks.
    pub expires_tick: u64,
}

/// One PR/DFX slot record inside [`FpgaSlotCoordinator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotEntry {
    /// Slot lifecycle state.
    pub state: SlotState,
    /// Bound IOMMU PR region descriptor, if any.
    pub iommu: Option<IommuPrRegion>,
    /// Active capability lease, if any.
    pub lease: Option<SlotLease>,
    /// Whether the slot's AXI/PR bridge decoupler is asserted.
    pub decoupled: bool,
    /// Last verified anti-rollback epoch committed on this slot.
    pub last_good_epoch: u64,
}

impl SlotEntry {
    const fn empty() -> Self {
        Self {
            state: SlotState::Empty,
            iommu: None,
            lease: None,
            decoupled: true,
            last_good_epoch: 0,
        }
    }
}

/// Errors produced by [`FpgaSlotCoordinator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotCoordinatorError {
    /// Slot index is outside `0..MAX_PR_SLOTS`.
    InvalidSlot,
    /// Operation is illegal in the current [`SlotState`].
    InvalidState(SlotState),
    /// Tenant ID is zero or lease duration is zero / exceeds [`MAX_LEASE_TICKS`].
    InvalidLease,
    /// Requested IOMMU PR region failed validation or overlapped another slot.
    Iommu(FpgaError),
    /// Hotplug latch forbids PR or lease operations (device absent or revoking).
    HotplugBlocked(HotplugLatchState),
    /// Preemption rejected because caller priority does not exceed holder priority.
    PreemptionDenied,
    /// Underlying discrete FPGA transport failed.
    Transport(TransportError),
    /// Active lease generation token does not match the caller's token.
    GenerationMismatch,
    /// Candidate anti-rollback epoch is strictly lower than `last_good_epoch`.
    RollbackRejected,
}

impl From<FpgaError> for SlotCoordinatorError {
    fn from(value: FpgaError) -> Self {
        Self::Iommu(value)
    }
}

impl From<TransportError> for SlotCoordinatorError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

/// Coordinator for discrete FPGA PR/DFX slots, IOMMU isolation, preemption, and rollback.
#[derive(Clone, Debug)]
pub struct FpgaSlotCoordinator {
    slots: [SlotEntry; MAX_PR_SLOTS],
    next_generation: u64,
}

impl Default for FpgaSlotCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl FpgaSlotCoordinator {
    /// Creates a coordinator with all [`MAX_PR_SLOTS`] slots empty and decoupled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [SlotEntry::empty(); MAX_PR_SLOTS],
            next_generation: 1,
        }
    }

    /// Returns a read-only view of `slot_id`.
    pub const fn slot(&self, slot_id: u8) -> Result<&SlotEntry, SlotCoordinatorError> {
        let idx = slot_id as usize;
        if idx >= MAX_PR_SLOTS {
            return Err(SlotCoordinatorError::InvalidSlot);
        }
        Ok(&self.slots[idx])
    }

    /// Ensures the composed [`HotplugLatchState`] permits normal slot operations.
    const fn check_hotplug(state: HotplugLatchState) -> Result<(), SlotCoordinatorError> {
        match state {
            HotplugLatchState::Online => Ok(()),
            other => Err(SlotCoordinatorError::HotplugBlocked(other)),
        }
    }

    /// Reserves an empty slot for `tenant_id` with a non-overlapping [`IommuPrRegion`].
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_slot(
        &mut self,
        slot_id: u8,
        tenant_id: u32,
        priority: u8,
        region: IommuPrRegion,
        now_tick: u64,
        lease_ticks: u64,
        hotplug_state: HotplugLatchState,
    ) -> Result<SlotLease, SlotCoordinatorError> {
        Self::check_hotplug(hotplug_state)?;
        let idx = slot_id as usize;
        if idx >= MAX_PR_SLOTS {
            return Err(SlotCoordinatorError::InvalidSlot);
        }
        if tenant_id == 0 || lease_ticks == 0 || lease_ticks > MAX_LEASE_TICKS {
            return Err(SlotCoordinatorError::InvalidLease);
        }
        let expires_tick = now_tick
            .checked_add(lease_ticks)
            .ok_or(SlotCoordinatorError::InvalidLease)?;
        if !validate_pr_iova_range(region.base_iova, region.size, region.domain_id) {
            return Err(SlotCoordinatorError::Iommu(FpgaError::InvalidPrRegion));
        }
        if self.slots[idx].state != SlotState::Empty {
            return Err(SlotCoordinatorError::InvalidState(self.slots[idx].state));
        }
        let mut i = 0;
        while i < MAX_PR_SLOTS {
            if let Some(existing) = self.slots[i].iommu
                && (existing.region_id == region.region_id
                    || pr_regions_overlap(
                        existing.base_iova,
                        existing.size,
                        region.base_iova,
                        region.size,
                    ))
            {
                return Err(SlotCoordinatorError::Iommu(FpgaError::RegionOverlap));
            }
            i += 1;
        }
        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        let lease = SlotLease {
            slot_id,
            tenant_id,
            domain_id: region.domain_id,
            priority,
            generation,
            expires_tick,
        };
        let slot = &mut self.slots[idx];
        slot.state = SlotState::Reserved;
        slot.iommu = Some(region);
        slot.lease = Some(lease);
        slot.decoupled = true;
        Ok(lease)
    }

    /// Isolates the slot's IOMMU region (quiesce DMA + invalidate IOTLB) and asserts
    /// the PR bridge decoupler over `ops`, entering [`SlotState::Programming`].
    pub fn begin_reconfigure<T: TransportOps>(
        &mut self,
        slot_id: u8,
        generation: u64,
        candidate_epoch: u64,
        hotplug_state: HotplugLatchState,
        ops: &mut T,
    ) -> Result<(), SlotCoordinatorError> {
        Self::check_hotplug(hotplug_state)?;
        let idx = slot_id as usize;
        if idx >= MAX_PR_SLOTS {
            return Err(SlotCoordinatorError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if slot.state != SlotState::Reserved {
            return Err(SlotCoordinatorError::InvalidState(slot.state));
        }
        let Some(lease) = slot.lease else {
            return Err(SlotCoordinatorError::InvalidState(slot.state));
        };
        if lease.generation != generation {
            return Err(SlotCoordinatorError::GenerationMismatch);
        }
        if candidate_epoch < slot.last_good_epoch {
            return Err(SlotCoordinatorError::RollbackRejected);
        }
        ops.assert_pr_decouple(slot_id, true).inspect_err(|_| {
            slot.state = SlotState::Faulted;
            slot.decoupled = true;
        })?;
        slot.decoupled = true;
        let Some(ref mut region) = slot.iommu else {
            slot.state = SlotState::Faulted;
            return Err(SlotCoordinatorError::Iommu(FpgaError::RegionNotFound));
        };
        region.quiesce_dma();
        region.invalidate_iotlb()?;
        slot.state = SlotState::Programming;
        Ok(())
    }

    /// Streams a bitstream chunk and transitions to [`SlotState::Active`] once DONE succeeds.
    ///
    /// On any transport error, the slot fails closed into [`SlotState::Faulted`] with the
    /// PR bridge remaining decoupled.
    pub fn program_and_activate<T: TransportOps>(
        &mut self,
        slot_id: u8,
        generation: u64,
        bitstream_chunk: &[u8],
        new_epoch: u64,
        ops: &mut T,
    ) -> Result<(), SlotCoordinatorError> {
        let idx = slot_id as usize;
        if idx >= MAX_PR_SLOTS {
            return Err(SlotCoordinatorError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if slot.state != SlotState::Programming {
            return Err(SlotCoordinatorError::InvalidState(slot.state));
        }
        let Some(lease) = slot.lease else {
            return Err(SlotCoordinatorError::InvalidState(slot.state));
        };
        if lease.generation != generation {
            return Err(SlotCoordinatorError::GenerationMismatch);
        }
        if new_epoch < slot.last_good_epoch {
            slot.state = SlotState::Faulted;
            return Err(SlotCoordinatorError::RollbackRejected);
        }
        if !slot.decoupled {
            slot.state = SlotState::Faulted;
            return Err(SlotCoordinatorError::Transport(
                TransportError::DecouplerNotAsserted,
            ));
        }
        if let Err(err) = ops.write_bitstream_chunk(slot_id, bitstream_chunk) {
            slot.state = SlotState::Faulted;
            slot.decoupled = true;
            return Err(SlotCoordinatorError::Transport(err));
        }
        match ops.query_done(slot_id) {
            Ok(true) => {}
            Ok(false) => {
                slot.state = SlotState::Faulted;
                slot.decoupled = true;
                return Err(SlotCoordinatorError::Transport(
                    TransportError::ProgramFailed,
                ));
            }
            Err(err) => {
                slot.state = SlotState::Faulted;
                slot.decoupled = true;
                return Err(SlotCoordinatorError::Transport(err));
            }
        }
        let Some(ref mut region) = slot.iommu else {
            slot.state = SlotState::Faulted;
            return Err(SlotCoordinatorError::Iommu(FpgaError::RegionNotFound));
        };
        region.release_for_operation().inspect_err(|_| {
            slot.state = SlotState::Faulted;
            slot.decoupled = true;
        })?;
        ops.assert_pr_decouple(slot_id, false).inspect_err(|_| {
            slot.state = SlotState::Faulted;
            slot.decoupled = true;
        })?;
        slot.decoupled = false;
        slot.last_good_epoch = new_epoch;
        slot.state = SlotState::Active;
        Ok(())
    }

    /// Preempts an active slot strictly when `requester_priority > current_priority`,
    /// asserting bridge decouple, quiescing DMA, invalidating IOTLB, and freeing the slot.
    pub fn preempt_slot<T: TransportOps>(
        &mut self,
        slot_id: u8,
        requester_priority: u8,
        ops: &mut T,
    ) -> Result<(), SlotCoordinatorError> {
        let idx = slot_id as usize;
        if idx >= MAX_PR_SLOTS {
            return Err(SlotCoordinatorError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if slot.state != SlotState::Active {
            return Err(SlotCoordinatorError::InvalidState(slot.state));
        }
        let Some(lease) = slot.lease else {
            return Err(SlotCoordinatorError::InvalidState(slot.state));
        };
        if requester_priority <= lease.priority {
            return Err(SlotCoordinatorError::PreemptionDenied);
        }
        slot.state = SlotState::Preempting;
        let _ = ops.assert_pr_decouple(slot_id, true);
        slot.decoupled = true;
        if let Some(ref mut region) = slot.iommu {
            region.quiesce_dma();
            let _ = region.invalidate_iotlb();
        }
        slot.lease = None;
        slot.iommu = None;
        slot.state = SlotState::Empty;
        Ok(())
    }

    /// Rolls back a `Faulted` or `Programming` slot into `Empty`, keeping the bridge
    /// decoupled and preserving `last_good_epoch` monotonically.
    pub fn rollback_slot<T: TransportOps>(
        &mut self,
        slot_id: u8,
        ops: &mut T,
    ) -> Result<u64, SlotCoordinatorError> {
        let idx = slot_id as usize;
        if idx >= MAX_PR_SLOTS {
            return Err(SlotCoordinatorError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if !matches!(
            slot.state,
            SlotState::Faulted | SlotState::Programming | SlotState::Reserved
        ) {
            return Err(SlotCoordinatorError::InvalidState(slot.state));
        }
        let _ = ops.assert_pr_decouple(slot_id, true);
        slot.decoupled = true;
        if let Some(ref mut region) = slot.iommu {
            region.quiesce_dma();
            let _ = region.invalidate_iotlb();
        }
        slot.lease = None;
        slot.iommu = None;
        slot.state = SlotState::Empty;
        Ok(slot.last_good_epoch)
    }

    /// Reclaims any active slot whose lease expired at or before `now_tick`.
    pub fn reclaim_expired<T: TransportOps>(&mut self, now_tick: u64, ops: &mut T) -> usize {
        let mut reclaimed = 0usize;
        let mut i = 0;
        while i < MAX_PR_SLOTS {
            let expired = matches!(self.slots[i].state, SlotState::Active | SlotState::Reserved)
                && self.slots[i]
                    .lease
                    .is_some_and(|l| now_tick >= l.expires_tick);
            if expired {
                let _ = ops.assert_pr_decouple(i as u8, true);
                let slot = &mut self.slots[i];
                slot.decoupled = true;
                if let Some(ref mut region) = slot.iommu {
                    region.quiesce_dma();
                    let _ = region.invalidate_iotlb();
                }
                slot.lease = None;
                slot.iommu = None;
                slot.state = SlotState::Empty;
                reclaimed += 1;
            }
            i += 1;
        }
        reclaimed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_fabric::{FaultInjection, MockFpgaFabric};
    use crate::transport::{
        CxlFpgaConfig, CxlMode, PCI_VENDOR_XILINX, PcieFpgaConfig, TransportEndpoint, UsbJtagConfig,
    };

    fn pcie_endpoint(link_up: bool) -> TransportEndpoint {
        TransportEndpoint::Pcie(PcieFpgaConfig {
            vendor_id: PCI_VENDOR_XILINX,
            device_id: 0x505C,
            bdf: 0x0500,
            bar0_base: 0xFE00_0000,
            bar0_len: 0x10_0000,
            link_up,
        })
    }

    #[test]
    fn validates_all_three_transports_and_rejects_poison() {
        assert!(pcie_endpoint(true).validate().is_ok());
        assert_eq!(
            TransportEndpoint::Pcie(PcieFpgaConfig {
                vendor_id: PCI_VENDOR_XILINX,
                device_id: 0x505C,
                bdf: 0x0500,
                bar0_base: 0xFFFF_FFFF,
                bar0_len: 0x1000,
                link_up: true,
            })
            .validate(),
            Err(TransportError::InvalidConfig)
        );
        assert!(
            TransportEndpoint::Cxl(CxlFpgaConfig {
                vendor_id: PCI_VENDOR_XILINX,
                device_id: 0x505D,
                hdm_base: 0x10_0000_0000,
                hdm_len: 0x1000_0000,
                mode: CxlMode::Type2Full,
                decoder_committed: true,
            })
            .validate()
            .is_ok()
        );
        assert!(
            TransportEndpoint::UsbJtag(UsbJtagConfig {
                vendor_id: 0x0403,
                product_id: 0x6010,
                interface_num: 0,
                max_packet_size: 512,
                max_chunk_bytes: 4096,
            })
            .validate()
            .is_ok()
        );
        assert_eq!(
            TransportEndpoint::UsbJtag(UsbJtagConfig {
                vendor_id: 0x0403,
                product_id: 0x6010,
                interface_num: 0,
                max_packet_size: 500,
                max_chunk_bytes: 4096,
            })
            .validate(),
            Err(TransportError::InvalidConfig)
        );
    }

    #[test]
    fn reserve_program_activate_preempt_lifecycle() {
        let mut fabric = MockFpgaFabric::new(pcie_endpoint(true)).unwrap();
        let mut coord = FpgaSlotCoordinator::new();
        let region = IommuPrRegion::new(1, 7, 0x2000_0000, 0x10_0000).unwrap();

        let lease = coord
            .reserve_slot(0, 42, 5, region, 100, 500, HotplugLatchState::Online)
            .unwrap();
        coord
            .begin_reconfigure(
                0,
                lease.generation,
                1,
                HotplugLatchState::Online,
                &mut fabric,
            )
            .unwrap();
        assert!(fabric.is_decoupled(0));
        coord
            .program_and_activate(0, lease.generation, &[0xAA; 64], 2, &mut fabric)
            .unwrap();
        assert!(!fabric.is_decoupled(0));
        assert_eq!(coord.slot(0).unwrap().state, SlotState::Active);
        assert_eq!(coord.slot(0).unwrap().last_good_epoch, 2);

        // Lower-or-equal priority preemption rejected.
        assert_eq!(
            coord.preempt_slot(0, 5, &mut fabric),
            Err(SlotCoordinatorError::PreemptionDenied)
        );
        // Strictly higher priority preemption succeeds and decouples.
        coord.preempt_slot(0, 6, &mut fabric).unwrap();
        assert!(fabric.is_decoupled(0));
        assert_eq!(coord.slot(0).unwrap().state, SlotState::Empty);
        assert_eq!(coord.slot(0).unwrap().last_good_epoch, 2);
    }

    #[test]
    fn rejects_overlapping_iommu_and_surprise_removed_hotplug() {
        let mut coord = FpgaSlotCoordinator::new();
        let r0 = IommuPrRegion::new(1, 7, 0x2000_0000, 0x10_0000).unwrap();
        let r1 = IommuPrRegion::new(2, 8, 0x2008_0000, 0x10_0000).unwrap();

        assert_eq!(
            coord.reserve_slot(0, 1, 1, r0, 0, 100, HotplugLatchState::SurpriseLost),
            Err(SlotCoordinatorError::HotplugBlocked(
                HotplugLatchState::SurpriseLost
            ))
        );
        coord
            .reserve_slot(0, 1, 1, r0, 0, 100, HotplugLatchState::Online)
            .unwrap();
        assert_eq!(
            coord.reserve_slot(1, 2, 1, r1, 0, 100, HotplugLatchState::Online),
            Err(SlotCoordinatorError::Iommu(FpgaError::RegionOverlap))
        );
    }

    #[test]
    fn fault_triggers_fail_closed_and_rollback_preserves_epoch() {
        let mut fabric = MockFpgaFabric::new(pcie_endpoint(true)).unwrap();
        let mut coord = FpgaSlotCoordinator::new();
        let r0 = IommuPrRegion::new(1, 7, 0x2000_0000, 0x10_0000).unwrap();

        let l1 = coord
            .reserve_slot(0, 1, 2, r0, 0, 1000, HotplugLatchState::Online)
            .unwrap();
        coord
            .begin_reconfigure(0, l1.generation, 3, HotplugLatchState::Online, &mut fabric)
            .unwrap();
        coord
            .program_and_activate(0, l1.generation, &[1; 32], 3, &mut fabric)
            .unwrap();
        coord.preempt_slot(0, 9, &mut fabric).unwrap();

        // Rollback attempt with lower epoch is rejected.
        let l2 = coord
            .reserve_slot(0, 2, 2, r0, 10, 1000, HotplugLatchState::Online)
            .unwrap();
        assert_eq!(
            coord.begin_reconfigure(0, l2.generation, 2, HotplugLatchState::Online, &mut fabric),
            Err(SlotCoordinatorError::RollbackRejected)
        );

        // Watchdog expiry fails closed with decoupler asserted.
        coord
            .begin_reconfigure(0, l2.generation, 4, HotplugLatchState::Online, &mut fabric)
            .unwrap();
        fabric.set_fault(FaultInjection::WatchdogExpired);
        assert_eq!(
            coord.program_and_activate(0, l2.generation, &[2; 32], 4, &mut fabric),
            Err(SlotCoordinatorError::Transport(
                TransportError::WatchdogExpired
            ))
        );
        assert!(fabric.is_decoupled(0));
        assert_eq!(coord.slot(0).unwrap().state, SlotState::Faulted);
        let floor = coord.rollback_slot(0, &mut fabric).unwrap();
        assert_eq!(floor, 3);
        assert_eq!(coord.slot(0).unwrap().state, SlotState::Empty);
    }

    #[test]
    fn reclaims_expired_leases_and_decouples() {
        let mut fabric = MockFpgaFabric::new(pcie_endpoint(true)).unwrap();
        let mut coord = FpgaSlotCoordinator::new();
        let r0 = IommuPrRegion::new(1, 7, 0x2000_0000, 0x10_0000).unwrap();
        let l = coord
            .reserve_slot(0, 1, 1, r0, 50, 100, HotplugLatchState::Online)
            .unwrap();
        coord
            .begin_reconfigure(0, l.generation, 1, HotplugLatchState::Online, &mut fabric)
            .unwrap();
        coord
            .program_and_activate(0, l.generation, &[7; 16], 1, &mut fabric)
            .unwrap();
        assert_eq!(coord.reclaim_expired(149, &mut fabric), 0);
        assert_eq!(coord.reclaim_expired(150, &mut fabric), 1);
        assert!(fabric.is_decoupled(0));
        assert_eq!(coord.slot(0).unwrap().state, SlotState::Empty);
    }

    #[cfg(not(loom))]
    #[test]
    fn latch_pack_unpack_and_fault_recovery() {
        let latch = crate::latch::AtomicTransportLatch::new();
        let e1 = latch.bring_online().unwrap();
        assert_eq!(e1, 1);
        assert_eq!(latch.try_acquire_lease().unwrap(), 1);
        // Cannot enter reconfigure while a lease is held.
        assert_eq!(
            latch.enter_reconfigure(),
            Err(crate::latch::TransportLatchError::InvalidState)
        );
        latch.release_lease(1).unwrap();
        assert_eq!(latch.enter_reconfigure().unwrap(), 1);
        let e2 = latch.finish_reconfigure(1).unwrap();
        assert_eq!(e2, 2);
        assert_eq!(latch.latch_fault(), 2);
        assert_eq!(latch.recover_idle().unwrap(), 3);
    }
}
