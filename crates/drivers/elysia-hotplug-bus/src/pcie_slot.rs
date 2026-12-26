//! PCIe Express Native Hotplug (`SlotCap`/`SlotCtl`/`SlotSta`) and SHPC event
//! decoding with fail-closed `0xFFFF_FFFF` / `0xFFFF` surprise-removal detection
//! (`DAB-1429`, `M23.2`).

/// PCI Express Capability ID (`0x10`).
pub const PCI_CAP_ID_PCIE: u8 = 0x10;
/// Offset of `Slot Capabilities` inside the PCIe capability structure.
pub const PCIE_EXP_SLOTCAP_OFF: u16 = 0x14;
/// Offset of `Slot Control` inside the PCIe capability structure.
pub const PCIE_EXP_SLOTCTL_OFF: u16 = 0x18;
/// Offset of `Slot Status` inside the PCIe capability structure.
pub const PCIE_EXP_SLOTSTA_OFF: u16 = 0x1A;

/// `SlotSta`: Attention Button Pressed (RW1C).
pub const SLOT_STA_ABP: u16 = 1 << 0;
/// `SlotSta`: Power Fault Detected (RW1C).
pub const SLOT_STA_PFD: u16 = 1 << 1;
/// `SlotSta`: MRL Sensor Changed (RW1C).
pub const SLOT_STA_MRLSC: u16 = 1 << 2;
/// `SlotSta`: Presence Detect Changed (RW1C).
pub const SLOT_STA_PDC: u16 = 1 << 3;
/// `SlotSta`: Command Completed (RW1C).
pub const SLOT_STA_CC: u16 = 1 << 4;
/// `SlotSta`: MRL Sensor State (read-only).
pub const SLOT_STA_MRLSS: u16 = 1 << 5;
/// `SlotSta`: Presence Detect State (read-only, 1 = card present).
pub const SLOT_STA_PDS: u16 = 1 << 6;
/// `SlotSta`: Data Link Layer State Changed (RW1C).
pub const SLOT_STA_DLLSC: u16 = 1 << 8;
/// Mask of all write-1-to-clear event bits in `SlotSta`.
pub const SLOT_STA_ALL_RW1C: u16 =
    SLOT_STA_ABP | SLOT_STA_PFD | SLOT_STA_MRLSC | SLOT_STA_PDC | SLOT_STA_CC | SLOT_STA_DLLSC;

/// `SlotCtl`: Presence Detect Changed Enable.
pub const SLOT_CTL_PDCE: u16 = 1 << 3;
/// `SlotCtl`: Hot-Plug Interrupt Enable.
pub const SLOT_CTL_HPIE: u16 = 1 << 5;
/// `SlotCtl`: Power Controller Control (0 = power on, 1 = power off).
pub const SLOT_CTL_PCC: u16 = 1 << 10;
/// `SlotCtl`: Data Link Layer State Changed Enable.
pub const SLOT_CTL_DLLSCE: u16 = 1 << 12;

/// All-ones 32-bit PCIe config/MMIO poison value indicating surprise removal or bus fault.
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;
/// All-ones 16-bit PCIe config/MMIO poison value indicating surprise removal or bus fault.
pub const MMIO_POISON_16: u16 = 0xFFFF;

/// Returns `true` iff a 32-bit PCIe config/MMIO read returned all-ones poison.
#[inline]
#[must_use]
pub const fn is_surprise_removed_u32(val: u32) -> bool {
    val == MMIO_POISON_32
}

/// Returns `true` iff a 16-bit PCIe config/MMIO read returned all-ones poison.
#[inline]
#[must_use]
pub const fn is_surprise_removed_u16(val: u16) -> bool {
    val == MMIO_POISON_16
}

/// Decoded hotplug event from a `SlotSta` sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotEvent {
    /// No removal/fault event pending; slot remains steady.
    Steady,
    /// Graceful eject requested via Attention Button Pressed (`ABP`).
    GracefulEjectRequested,
    /// Device vanished (`0xFFFF` poison or `PDS` dropped while previously present).
    SurpriseRemoved,
    /// Power controller reported a fault (`PFD`).
    PowerFault,
    /// Data link layer transitioned (`DLLSC`).
    LinkStateChanged,
}

/// Decodes a `SlotSta` register read into a prioritized [`SlotEvent`].
///
/// Always checks all-ones poison first, then power fault, then surprise absence.
#[must_use]
pub const fn decode_slot_event(slot_sta: u16, prev_present: bool) -> SlotEvent {
    if is_surprise_removed_u16(slot_sta) {
        return SlotEvent::SurpriseRemoved;
    }
    if (slot_sta & SLOT_STA_PFD) != 0 {
        return SlotEvent::PowerFault;
    }
    let present = (slot_sta & SLOT_STA_PDS) != 0;
    if prev_present && !present {
        return SlotEvent::SurpriseRemoved;
    }
    if (slot_sta & SLOT_STA_ABP) != 0 {
        return SlotEvent::GracefulEjectRequested;
    }
    if (slot_sta & SLOT_STA_DLLSC) != 0 {
        return SlotEvent::LinkStateChanged;
    }
    SlotEvent::Steady
}

/// Computes the `SlotCtl` value to power down a slot safely and silence hotplug IRQs.
#[inline]
#[must_use]
pub const fn build_power_off_slot_ctl(current_ctl: u16) -> u16 {
    (current_ctl | SLOT_CTL_PCC) & !(SLOT_CTL_HPIE | SLOT_CTL_PDCE | SLOT_CTL_DLLSCE)
}

/// Fail-closed lifecycle state of one PCIe hotplug slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotLifecycleState {
    /// Slot is empty; no device or DMA buffers attached.
    Empty,
    /// Device detected and being enumerated.
    Probing,
    /// Device online and permitted to hold active DMA mappings.
    Online,
    /// Graceful eject initiated; refusing new submissions and draining inflight I/O.
    Draining,
    /// All device queues quiesced cleanly; awaiting IOMMU revocation.
    Quiesced,
    /// Surprise removal or power fault detected; device permanently fenced off.
    SurpriseLost,
    /// IOMMU devtab + IOTLB invalidation fence issued; awaiting completion ack.
    RevokingIommu,
    /// IOMMU invalidation fence acknowledged; DMA buffers safe to reclaim.
    Reclaimable,
}

/// Error returned on illegal slot state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotError {
    /// Requested transition is disallowed in the current state.
    InvalidTransition(SlotLifecycleState),
    /// Buffer reclamation attempted before IOMMU invalidation fence acknowledgement.
    ReclaimBeforeIommuFence,
    /// Provided IOMMU revocation epoch does not match the active pending epoch.
    FenceEpochMismatch,
}

/// Pure-safe per-slot hotplug lifecycle state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotStateMachine {
    state: SlotLifecycleState,
    revoke_epoch: u64,
    acked_epoch: u64,
}

impl Default for SlotStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl SlotStateMachine {
    /// Creates an empty slot state machine at epoch `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SlotLifecycleState::Empty,
            revoke_epoch: 0,
            acked_epoch: 0,
        }
    }

    /// Returns the current lifecycle state.
    #[inline]
    #[must_use]
    pub const fn state(&self) -> SlotLifecycleState {
        self.state
    }

    /// Returns `true` iff DMA buffers are provably safe to return to the allocator.
    #[inline]
    #[must_use]
    pub const fn buffers_reclaimable(&self) -> bool {
        matches!(self.state, SlotLifecycleState::Reclaimable)
            && self.acked_epoch >= self.revoke_epoch
            && self.revoke_epoch > 0
    }

    /// Begins probing a newly detected device (`Empty -> Probing`).
    pub fn on_hot_add(&mut self) -> Result<(), SlotError> {
        if self.state != SlotLifecycleState::Empty {
            return Err(SlotError::InvalidTransition(self.state));
        }
        self.state = SlotLifecycleState::Probing;
        Ok(())
    }

    /// Marks probe complete (`Probing -> Online`).
    pub fn mark_online(&mut self) -> Result<(), SlotError> {
        if self.state != SlotLifecycleState::Probing {
            return Err(SlotError::InvalidTransition(self.state));
        }
        self.state = SlotLifecycleState::Online;
        Ok(())
    }

    /// Starts graceful removal drain (`Online -> Draining`).
    pub fn begin_graceful_eject(&mut self) -> Result<(), SlotError> {
        if self.state != SlotLifecycleState::Online {
            return Err(SlotError::InvalidTransition(self.state));
        }
        self.state = SlotLifecycleState::Draining;
        Ok(())
    }

    /// Marks graceful queue drain complete (`Draining -> Quiesced`).
    pub fn finish_drain(&mut self) -> Result<(), SlotError> {
        if self.state != SlotLifecycleState::Draining {
            return Err(SlotError::InvalidTransition(self.state));
        }
        self.state = SlotLifecycleState::Quiesced;
        Ok(())
    }

    /// Latches surprise removal or power fault from any active/probing/draining state.
    pub fn on_surprise_remove(&mut self) -> Result<(), SlotError> {
        match self.state {
            SlotLifecycleState::Probing
            | SlotLifecycleState::Online
            | SlotLifecycleState::Draining
            | SlotLifecycleState::Quiesced => {
                self.state = SlotLifecycleState::SurpriseLost;
                Ok(())
            }
            other => Err(SlotError::InvalidTransition(other)),
        }
    }

    /// Initiates IOMMU devtab + IOTLB invalidation (`Quiesced | SurpriseLost -> RevokingIommu`).
    pub fn begin_iommu_revoke(&mut self) -> Result<u64, SlotError> {
        match self.state {
            SlotLifecycleState::Quiesced | SlotLifecycleState::SurpriseLost => {
                let next = self
                    .revoke_epoch
                    .checked_add(1)
                    .ok_or(SlotError::FenceEpochMismatch)?;
                self.revoke_epoch = next;
                self.state = SlotLifecycleState::RevokingIommu;
                Ok(next)
            }
            other => Err(SlotError::InvalidTransition(other)),
        }
    }

    /// Acknowledges completion of the IOMMU invalidation fence for `epoch`.
    pub fn ack_iommu_revoke(&mut self, epoch: u64) -> Result<(), SlotError> {
        if self.state != SlotLifecycleState::RevokingIommu {
            return Err(SlotError::InvalidTransition(self.state));
        }
        if epoch != self.revoke_epoch {
            return Err(SlotError::FenceEpochMismatch);
        }
        self.acked_epoch = epoch;
        self.state = SlotLifecycleState::Reclaimable;
        Ok(())
    }

    /// Completes buffer reclamation and resets the slot (`Reclaimable -> Empty`).
    pub fn finish_reclaim(&mut self) -> Result<(), SlotError> {
        if !self.buffers_reclaimable() {
            return Err(SlotError::ReclaimBeforeIommuFence);
        }
        self.state = SlotLifecycleState::Empty;
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn slot_event_decoding_prioritizes_poison_and_power_fault() {
        assert!(is_surprise_removed_u32(MMIO_POISON_32));
        assert!(!is_surprise_removed_u32(0x1234_5678));
        assert_eq!(
            decode_slot_event(MMIO_POISON_16, true),
            SlotEvent::SurpriseRemoved
        );
        assert_eq!(
            decode_slot_event(SLOT_STA_PFD | SLOT_STA_ABP, true),
            SlotEvent::PowerFault
        );
        assert_eq!(decode_slot_event(0, true), SlotEvent::SurpriseRemoved);
        assert_eq!(
            decode_slot_event(SLOT_STA_PDS | SLOT_STA_ABP, true),
            SlotEvent::GracefulEjectRequested
        );
        assert_eq!(
            decode_slot_event(SLOT_STA_PDS | SLOT_STA_DLLSC, true),
            SlotEvent::LinkStateChanged
        );
        assert_eq!(decode_slot_event(SLOT_STA_PDS, true), SlotEvent::Steady);
        let ctl = build_power_off_slot_ctl(SLOT_CTL_HPIE | SLOT_CTL_PDCE | SLOT_CTL_DLLSCE);
        assert_eq!(ctl, SLOT_CTL_PCC);
    }

    #[test]
    fn slot_lifecycle_enforces_iommu_fence_before_reclaim() {
        let mut sm = SlotStateMachine::new();
        assert_eq!(sm.finish_reclaim(), Err(SlotError::ReclaimBeforeIommuFence));
        sm.on_hot_add().unwrap();
        sm.mark_online().unwrap();
        sm.begin_graceful_eject().unwrap();
        assert_eq!(sm.finish_reclaim(), Err(SlotError::ReclaimBeforeIommuFence));
        sm.finish_drain().unwrap();
        let ep = sm.begin_iommu_revoke().unwrap();
        assert_eq!(
            sm.ack_iommu_revoke(ep.wrapping_add(1)),
            Err(SlotError::FenceEpochMismatch)
        );
        assert!(!sm.buffers_reclaimable());
        sm.ack_iommu_revoke(ep).unwrap();
        assert!(sm.buffers_reclaimable());
        sm.finish_reclaim().unwrap();
        assert_eq!(sm.state(), SlotLifecycleState::Empty);

        // Surprise removal path
        sm.on_hot_add().unwrap();
        sm.mark_online().unwrap();
        sm.on_surprise_remove().unwrap();
        assert_eq!(sm.finish_reclaim(), Err(SlotError::ReclaimBeforeIommuFence));
        let ep2 = sm.begin_iommu_revoke().unwrap();
        assert!(ep2 > ep);
        sm.ack_iommu_revoke(ep2).unwrap();
        sm.finish_reclaim().unwrap();
    }
}
