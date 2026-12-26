//! Standalone Verus invariants for `elysia-fpga-transport` (Wave 84 Track 84A, DAB-1434).

use vstd::prelude::*;

verus! {

pub const MAX_TRANSPORT_BAR_LEN: u64 = 68_719_476_736;
pub const MAX_JTAG_CHUNK_BYTES: usize = 65_536;
pub const TRANSPORT_MMIO_POISON_32: u32 = 0xFFFF_FFFF;
pub const TRANSPORT_MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MAX_PR_SLOTS: usize = 8;
pub const MAX_LEASE_TICKS: u64 = 60_000;
pub const MAX_LEASE_COUNT: u8 = 31;
pub const TRANSPORT_STATE_MASK: u64 = 0x7;
pub const TRANSPORT_LEASE_MASK: u64 = 0x1F;
pub const TRANSPORT_LEASE_SHIFT: u32 = 3;
pub const TRANSPORT_EPOCH_SHIFT: u32 = 8;
pub const MAX_TRANSPORT_EPOCH: u64 = 0x00FF_FFFF_FFFF_FFFFu64;
pub const PR_REGION_PAGE_SIZE: u64 = 4096;

pub open spec fn spec_pcie_valid(
    vendor_id: u16,
    device_id: u16,
    bar0_base: u64,
    bar0_len: u64,
) -> bool {
    vendor_id != 0
        && vendor_id != 0xFFFFu16
        && device_id != 0
        && device_id != 0xFFFFu16
        && bar0_base != 0
        && bar0_base != (TRANSPORT_MMIO_POISON_32 as u64)
        && bar0_base != TRANSPORT_MMIO_POISON_64
        && bar0_len != 0
        && bar0_len <= MAX_TRANSPORT_BAR_LEN
        && (bar0_base % PR_REGION_PAGE_SIZE) == 0
        && (bar0_len % PR_REGION_PAGE_SIZE) == 0
        && (bar0_base as nat) + (bar0_len as nat) <= (u64::MAX as nat)
}

pub open spec fn spec_usb_jtag_valid(
    vendor_id: u16,
    product_id: u16,
    max_packet_size: u16,
    max_chunk_bytes: usize,
) -> bool {
    vendor_id != 0
        && vendor_id != 0xFFFFu16
        && product_id != 0
        && product_id != 0xFFFFu16
        && max_packet_size >= 8
        && max_packet_size <= 1024
        && max_chunk_bytes >= 1
        && max_chunk_bytes <= MAX_JTAG_CHUNK_BYTES
}

pub open spec fn spec_preempt_allowed(requester_priority: u8, holder_priority: u8) -> bool {
    requester_priority > holder_priority
}

pub open spec fn spec_reconfigure_allowed(
    state_is_online: bool,
    active_leases: u8,
    decoupled: bool,
    candidate_epoch: u64,
    last_good_epoch: u64,
) -> bool {
    state_is_online && active_leases == 0 && decoupled && candidate_epoch >= last_good_epoch
}

pub open spec fn spec_pack_word(state: u8, leases: u8, epoch: u64) -> u64 {
    ((epoch & MAX_TRANSPORT_EPOCH) << TRANSPORT_EPOCH_SHIFT)
        | (((leases & (TRANSPORT_LEASE_MASK as u8)) as u64) << TRANSPORT_LEASE_SHIFT)
        | ((state & (TRANSPORT_STATE_MASK as u8)) as u64)
}

pub proof fn lemma_poison_bar_rejected(vendor_id: u16, device_id: u16, bar0_len: u64)
    ensures
        !spec_pcie_valid(vendor_id, device_id, 0u64, bar0_len),
        !spec_pcie_valid(vendor_id, device_id, TRANSPORT_MMIO_POISON_32 as u64, bar0_len),
        !spec_pcie_valid(vendor_id, device_id, TRANSPORT_MMIO_POISON_64, bar0_len),
{
}

pub proof fn lemma_zero_or_oversized_bar_rejected(vendor_id: u16, device_id: u16, bar0_base: u64)
    ensures
        !spec_pcie_valid(vendor_id, device_id, bar0_base, 0u64),
        !spec_pcie_valid(vendor_id, device_id, bar0_base, (MAX_TRANSPORT_BAR_LEN + 4096) as u64),
{
}

pub proof fn lemma_valid_bar_no_overflow(
    vendor_id: u16,
    device_id: u16,
    bar0_base: u64,
    bar0_len: u64,
)
    requires
        spec_pcie_valid(vendor_id, device_id, bar0_base, bar0_len),
    ensures
        (bar0_base as nat) + (bar0_len as nat) <= (u64::MAX as nat),
        bar0_len <= MAX_TRANSPORT_BAR_LEN,
{
}

pub proof fn lemma_preempt_strict_priority(requester: u8, holder: u8)
    requires
        requester <= holder,
    ensures
        !spec_preempt_allowed(requester, holder),
{
}

pub proof fn lemma_preempt_irreflexive(priority: u8)
    ensures
        !spec_preempt_allowed(priority, priority),
{
}

pub proof fn lemma_reconfigure_requires_zero_leases(
    state_is_online: bool,
    active_leases: u8,
    decoupled: bool,
    candidate_epoch: u64,
    last_good_epoch: u64,
)
    requires
        spec_reconfigure_allowed(
            state_is_online,
            active_leases,
            decoupled,
            candidate_epoch,
            last_good_epoch,
        ),
    ensures
        state_is_online,
        active_leases == 0,
        decoupled,
        candidate_epoch >= last_good_epoch,
{
}

pub proof fn lemma_rollback_epoch_blocked(
    state_is_online: bool,
    decoupled: bool,
    candidate_epoch: u64,
    last_good_epoch: u64,
)
    requires
        candidate_epoch < last_good_epoch,
    ensures
        !spec_reconfigure_allowed(state_is_online, 0u8, decoupled, candidate_epoch, last_good_epoch),
{
}

pub proof fn lemma_pack_unpack_round_trip(state: u8, leases: u8, epoch: u64)
    requires
        state <= 7u8,
        leases <= MAX_LEASE_COUNT,
        epoch <= MAX_TRANSPORT_EPOCH,
    ensures
        (spec_pack_word(state, leases, epoch) & TRANSPORT_STATE_MASK) == (state as u64),
        ((spec_pack_word(state, leases, epoch) >> TRANSPORT_LEASE_SHIFT) & TRANSPORT_LEASE_MASK)
            == (leases as u64),
        (spec_pack_word(state, leases, epoch) >> TRANSPORT_EPOCH_SHIFT) == epoch,
{
    assert(
        (spec_pack_word(state, leases, epoch) & 0x7u64) == (state as u64)
    ) by (bit_vector)
        requires
            state <= 7u8,
            leases <= 31u8,
            epoch <= 0x00FF_FFFF_FFFF_FFFFu64;
    assert(
        ((spec_pack_word(state, leases, epoch) >> 3u32) & 0x1Fu64) == (leases as u64)
    ) by (bit_vector)
        requires
            state <= 7u8,
            leases <= 31u8,
            epoch <= 0x00FF_FFFF_FFFF_FFFFu64;
    assert(
        (spec_pack_word(state, leases, epoch) >> 8u32) == epoch
    ) by (bit_vector)
        requires
            state <= 7u8,
            leases <= 31u8,
            epoch <= 0x00FF_FFFF_FFFF_FFFFu64;
}

pub proof fn lemma_usb_jtag_bounds(
    vendor_id: u16,
    product_id: u16,
    max_packet_size: u16,
    max_chunk_bytes: usize,
)
    requires
        spec_usb_jtag_valid(vendor_id, product_id, max_packet_size, max_chunk_bytes),
    ensures
        max_packet_size >= 8 && max_packet_size <= 1024,
        max_chunk_bytes >= 1 && max_chunk_bytes <= MAX_JTAG_CHUNK_BYTES,
{
}

pub proof fn lemma_lease_expiry_safe(now_tick: u64, lease_ticks: u64)
    requires
        lease_ticks >= 1 && lease_ticks <= MAX_LEASE_TICKS,
        now_tick <= u64::MAX - MAX_LEASE_TICKS,
    ensures
        (now_tick as nat) + (lease_ticks as nat) <= (u64::MAX as nat),
        (now_tick as nat) + (lease_ticks as nat) > (now_tick as nat),
{
}

} // verus!

fn main() {}
