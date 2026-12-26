//! Bounded Kani formal verification harnesses for `elysia-hotplug-bus`
//! (`DAB-1429`, `M23.2`). Zero `kani::assume` calls.

use crate::latch::{HotplugLatchState, MAX_EPOCH, pack_hotplug_word, unpack_hotplug_word};
use crate::pcie_slot::{
    MMIO_POISON_16, SLOT_CTL_DLLSCE, SLOT_CTL_HPIE, SLOT_CTL_PCC, SLOT_CTL_PDCE, SLOT_STA_PFD,
    SlotEvent, SlotLifecycleState, SlotStateMachine, build_power_off_slot_ctl, decode_slot_event,
};

#[kani::proof]
fn kani_slot_poison_always_surprise_removed() {
    let prev: bool = kani::any();
    assert_eq!(
        decode_slot_event(MMIO_POISON_16, prev),
        SlotEvent::SurpriseRemoved
    );
}

#[kani::proof]
fn kani_slot_power_fault_preempts_eject_and_link() {
    let sta: u16 = kani::any();
    if sta != MMIO_POISON_16 && (sta & SLOT_STA_PFD) != 0 {
        let prev: bool = kani::any();
        assert_eq!(decode_slot_event(sta, prev), SlotEvent::PowerFault);
    }
}

#[kani::proof]
fn kani_power_off_slot_ctl_sets_pcc_and_masks_irqs() {
    let ctl: u16 = kani::any();
    let off = build_power_off_slot_ctl(ctl);
    assert!((off & SLOT_CTL_PCC) != 0);
    assert!((off & (SLOT_CTL_HPIE | SLOT_CTL_PDCE | SLOT_CTL_DLLSCE)) == 0);
}

#[kani::proof]
fn kani_slot_cannot_reclaim_without_iommu_ack() {
    let mut sm = SlotStateMachine::new();
    assert!(!sm.buffers_reclaimable());
    assert!(sm.finish_reclaim().is_err());

    let _ = sm.on_hot_add();
    let _ = sm.mark_online();
    let surprise: bool = kani::any();
    if surprise {
        let _ = sm.on_surprise_remove();
    } else {
        let _ = sm.begin_graceful_eject();
        let _ = sm.finish_drain();
    }
    assert!(!sm.buffers_reclaimable());
    assert!(sm.finish_reclaim().is_err());
    if let Ok(ep) = sm.begin_iommu_revoke() {
        assert!(!sm.buffers_reclaimable());
        assert!(sm.ack_iommu_revoke(ep.wrapping_add(1)).is_err());
        assert!(!sm.buffers_reclaimable());
        assert!(sm.ack_iommu_revoke(ep).is_ok());
        assert!(sm.buffers_reclaimable());
        assert!(sm.finish_reclaim().is_ok());
        assert_eq!(sm.state(), SlotLifecycleState::Empty);
    }
}

#[kani::proof]
fn kani_hotplug_latch_word_roundtrip() {
    let sel: u8 = kani::any();
    let state = match sel % 6 {
        0 => HotplugLatchState::Empty,
        1 => HotplugLatchState::Online,
        2 => HotplugLatchState::Draining,
        3 => HotplugLatchState::SurpriseLost,
        4 => HotplugLatchState::Revoking,
        _ => HotplugLatchState::Reclaimable,
    };
    let epoch = kani::any::<u64>() & MAX_EPOCH;
    assert_eq!(
        unpack_hotplug_word(pack_hotplug_word(state, epoch)),
        (state, epoch)
    );
}
