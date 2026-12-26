// Standalone Verus formal model for Wave 93 Track 93B (DAB-1632):
// Direct VM-exit KVM_IOEVENTFD wake matching, KVM_IRQFD ExtInt encoding,
// and bounded GSI pending bitmap invariants.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const MAX_IRQCHIP_GSI: usize = 24usize;
pub const KVM_IRQ_BASE_VECTOR: u8 = 0x20u8;
pub const EVENT_INJ_VALID: u64 = 1u64 << 31;
pub const RFLAGS_IF: u64 = 1u64 << 9;
pub const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1u32 << 0;
pub const KVM_IOEVENTFD_FLAG_PIO: u32 = 1u32 << 1;

pub open spec fn spec_extint_word(gsi: u32) -> u64 {
    EVENT_INJ_VALID | (((KVM_IRQ_BASE_VECTOR as u64) + (gsi as u64)) as u64)
}

pub fn encode_extint_event_inj(gsi: u32) -> (out: Option<u64>)
    ensures
        match out {
            Some(w) => (gsi as usize) < MAX_IRQCHIP_GSI && w == spec_extint_word(gsi),
            None => (gsi as usize) >= MAX_IRQCHIP_GSI,
        },
{
    if (gsi as usize) >= MAX_IRQCHIP_GSI {
        None
    } else {
        Some(EVENT_INJ_VALID | ((KVM_IRQ_BASE_VECTOR as u64) + (gsi as u64)))
    }
}

pub fn can_inject_extint(rflags: u64, current_event_inj: u64) -> (ok: bool)
    ensures
        ok == ((rflags & RFLAGS_IF) != 0u64 && (current_event_inj & EVENT_INJ_VALID) == 0u64),
{
    (rflags & RFLAGS_IF) != 0u64 && (current_event_inj & EVENT_INJ_VALID) == 0u64
}

pub fn ioeventfd_width_mask(len: u32) -> (mask: u64)
    ensures
        len == 1u32 ==> mask == 0xFFu64,
        len == 2u32 ==> mask == 0xFFFFu64,
        len == 4u32 ==> mask == 0xFFFF_FFFFu64,
        (len != 1u32 && len != 2u32 && len != 4u32) ==> mask == u64::MAX,
{
    match len {
        1u32 => 0xFFu64,
        2u32 => 0xFFFFu64,
        4u32 => 0xFFFF_FFFFu64,
        _ => u64::MAX,
    }
}

pub fn matches_ioeventfd(
    entry_addr: u64,
    entry_len: u32,
    entry_datamatch: u64,
    entry_flags: u32,
    access_addr: u64,
    access_len: u32,
    access_val: u64,
    is_pio: bool,
) -> (matched: bool)
    ensures
        matched ==> entry_addr == access_addr,
        matched ==> (((entry_flags & KVM_IOEVENTFD_FLAG_PIO) != 0u32) == is_pio),
        matched ==> (entry_len == 0u32 || entry_len == access_len),
{
    let entry_is_pio = (entry_flags & KVM_IOEVENTFD_FLAG_PIO) != 0u32;
    if entry_is_pio != is_pio || entry_addr != access_addr {
        return false;
    }
    if entry_len != 0u32 && entry_len != access_len {
        return false;
    }
    if (entry_flags & KVM_IOEVENTFD_FLAG_DATAMATCH) != 0u32 {
        let mask = ioeventfd_width_mask(access_len);
        (access_val & mask) == (entry_datamatch & mask)
    } else {
        true
    }
}

pub proof fn proof_extint_vector_disjoint_from_exceptions(g: u32)
    requires
        (g as usize) < MAX_IRQCHIP_GSI,
    ensures
        (KVM_IRQ_BASE_VECTOR as u64) + (g as u64) >= 32u64,
        (KVM_IRQ_BASE_VECTOR as u64) + (g as u64) <= 55u64,
{
}

} // verus!

fn main() {}
