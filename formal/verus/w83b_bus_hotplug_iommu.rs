//! Unbounded Verus formal invariants for Wave 83B (`DAB-1429`, `M23.2`):
//! - PCIe `0xFFFF_FFFF` / `0xFFFF` surprise-removal poison detection
//! - Power-off `SlotCtl` sets `PCC` and clears all hotplug interrupt enables
//! - Reclaim forbidden before IOMMU invalidation fence epoch acknowledgement
//! - Single-word packed `AtomicBusHotplugLatch` `(state: 0..=5, epoch: 3..=63)` roundtrip

use vstd::prelude::*;

verus! {

pub spec const MMIO_POISON_32: u32 = 0xFFFF_FFFFu32;
pub spec const MMIO_POISON_16: u16 = 0xFFFFu16;
pub spec const SLOT_STA_PFD: u16 = 0x0002u16;
pub spec const SLOT_STA_PDS: u16 = 0x0040u16;
pub spec const SLOT_STA_ABP: u16 = 0x0001u16;
pub spec const SLOT_CTL_PDCE: u16 = 0x0008u16;
pub spec const SLOT_CTL_HPIE: u16 = 0x0020u16;
pub spec const SLOT_CTL_PCC: u16 = 0x0400u16;
pub spec const SLOT_CTL_DLLSCE: u16 = 0x1000u16;

pub spec const MAX_TBT_TUNNELS: usize = 32usize;
pub spec const MAX_INFLIGHT_CMDS: usize = 1024usize;
pub spec const NVME_STATUS_ABORTED_SURPRISE: u16 = 0x0007u16;

pub spec const STATE_MASK: u64 = 0x7u64;
pub spec const EPOCH_SHIFT: u64 = 3u64;
pub spec const MAX_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn is_poison_32(val: u32) -> bool {
    val == MMIO_POISON_32
}

pub open spec fn is_poison_16(val: u16) -> bool {
    val == MMIO_POISON_16
}

pub open spec fn power_off_slot_ctl(cur: u16) -> u16 {
    (cur | SLOT_CTL_PCC) & !(SLOT_CTL_HPIE | SLOT_CTL_PDCE | SLOT_CTL_DLLSCE)
}

pub proof fn proof_power_off_slot_ctl_sets_pcc_and_masks_irqs(cur: u16)
    ensures
        (power_off_slot_ctl(cur) & SLOT_CTL_PCC) == SLOT_CTL_PCC,
        (power_off_slot_ctl(cur) & (SLOT_CTL_HPIE | SLOT_CTL_PDCE | SLOT_CTL_DLLSCE)) == 0u16,
{
    let res = (cur | 0x0400u16) & !(0x0020u16 | 0x0008u16 | 0x1000u16);
    assert(res == power_off_slot_ctl(cur));
    assert((res & 0x0400u16) == 0x0400u16) by (bit_vector)
        requires
            res == ((cur | 0x0400u16) & !(0x0020u16 | 0x0008u16 | 0x1000u16));
    assert((res & (0x0020u16 | 0x0008u16 | 0x1000u16)) == 0u16) by (bit_vector)
        requires
            res == ((cur | 0x0400u16) & !(0x0020u16 | 0x0008u16 | 0x1000u16));
}

pub open spec fn can_reclaim_buffers(
    is_reclaimable_state: bool,
    inflight_cmds: nat,
    fence_acked: bool,
    revoke_epoch: nat,
    acked_epoch: nat,
) -> bool {
    is_reclaimable_state
        && inflight_cmds == 0
        && fence_acked
        && revoke_epoch > 0
        && acked_epoch >= revoke_epoch
}

pub proof fn proof_reclaim_requires_fence_ack_and_empty_queue(
    is_reclaimable_state: bool,
    inflight_cmds: nat,
    fence_acked: bool,
    revoke_epoch: nat,
    acked_epoch: nat,
)
    requires
        !is_reclaimable_state || inflight_cmds > 0 || !fence_acked || revoke_epoch == 0 || acked_epoch < revoke_epoch,
    ensures
        !can_reclaim_buffers(
            is_reclaimable_state,
            inflight_cmds,
            fence_acked,
            revoke_epoch,
            acked_epoch,
        ),
{
}

pub open spec fn can_teardown_nhi(live_pcie: nat, live_dp: nat, live_usb3: nat) -> bool {
    live_pcie == 0 && live_dp == 0 && live_usb3 == 0
}

pub proof fn proof_nhi_teardown_blocked_while_dependents_live(
    live_pcie: nat,
    live_dp: nat,
    live_usb3: nat,
)
    requires
        live_pcie > 0 || live_dp > 0 || live_usb3 > 0,
    ensures
        !can_teardown_nhi(live_pcie, live_dp, live_usb3),
{
}

pub open spec fn pack_hotplug_word(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | ((state as u64) & STATE_MASK)
}

pub proof fn proof_hotplug_word_roundtrip(state: u8, epoch: u64)
    requires
        state <= 5u8,
        epoch <= MAX_EPOCH,
    ensures
        (pack_hotplug_word(state, epoch) & STATE_MASK) == (state as u64),
        (pack_hotplug_word(state, epoch) >> EPOCH_SHIFT) == epoch,
{
    let s = state as u64;
    let w = ((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64);
    assert(w == pack_hotplug_word(state, epoch));
    assert((w & 0x7u64) == s) by (bit_vector)
        requires
            s <= 5u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
    assert((w >> 3u64) == epoch) by (bit_vector)
        requires
            s <= 5u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
}

pub proof fn proof_non_vacuous_witnesses()
    ensures
        is_poison_32(MMIO_POISON_32),
        is_poison_16(MMIO_POISON_16),
        !is_poison_32(0x1234_5678u32),
        can_reclaim_buffers(true, 0, true, 1, 1),
        !can_reclaim_buffers(true, 1, true, 1, 1),
        !can_reclaim_buffers(true, 0, false, 1, 1),
        can_teardown_nhi(0, 0, 0),
        !can_teardown_nhi(1, 0, 0),
        MAX_TBT_TUNNELS == 32usize,
        MAX_INFLIGHT_CMDS == 1024usize,
{
}

fn main() {}

} // verus!
