// Standalone Verus formal model for Wave 95 Track 95B (DAB-1675):
// Fail-closed MMIO MOV datamatch gating, bounded futex_waitv batch caps,
// and NTSync unique wait-all object validation.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1u32 << 0;
pub const KVM_IOEVENTFD_FLAG_PIO: u32 = 1u32 << 1;
pub const FUTEX_WAITV_MAX: usize = 128usize;
pub const NTSYNC_MAX_WAIT_COUNT: usize = 64usize;

pub fn check_mmio_datamatch_requires_decode(flags: u32, has_decoded: bool, entry_len: u32) -> (ok: bool)
    ensures
        ((flags & KVM_IOEVENTFD_FLAG_PIO) != 0u32) ==> !ok,
        ((flags & KVM_IOEVENTFD_FLAG_DATAMATCH) != 0u32 && !has_decoded) ==> !ok,
        ((flags & KVM_IOEVENTFD_FLAG_PIO) == 0u32
            && (flags & KVM_IOEVENTFD_FLAG_DATAMATCH) == 0u32
            && !has_decoded) ==> ok == (entry_len == 0u32 || entry_len == 4u32),
{
    if (flags & KVM_IOEVENTFD_FLAG_PIO) != 0u32 {
        return false;
    }
    if has_decoded {
        true
    } else if (flags & KVM_IOEVENTFD_FLAG_DATAMATCH) != 0u32 {
        false
    } else {
        entry_len == 0u32 || entry_len == 4u32
    }
}

pub fn check_mmio_fastpath_gate(next_rip: u64, rip: u64) -> (may_signal: bool)
    ensures
        may_signal == (next_rip > rip),
{
    next_rip > rip
}

pub fn check_waitv_cap_bounded(len: usize, max_entries: usize) -> (ok: bool)
    ensures
        ok == (max_entries > 0usize
            && max_entries <= FUTEX_WAITV_MAX
            && len > 0usize
            && len <= max_entries),
{
    max_entries > 0usize && max_entries <= FUTEX_WAITV_MAX && len > 0usize && len <= max_entries
}

pub fn check_ntsync_wait_count_bounded(count: usize) -> (ok: bool)
    ensures
        ok == (count <= NTSYNC_MAX_WAIT_COUNT),
{
    count <= NTSYNC_MAX_WAIT_COUNT
}

pub proof fn proof_mov_widths_valid(w: u32)
    requires
        w == 1u32 || w == 2u32 || w == 4u32 || w == 8u32,
    ensures
        w >= 1u32 && w <= 8u32,
{
}

pub proof fn proof_constants_consistent()
    ensures
        KVM_IOEVENTFD_FLAG_DATAMATCH == 1u32,
        KVM_IOEVENTFD_FLAG_PIO == 2u32,
        FUTEX_WAITV_MAX == 128usize,
        NTSYNC_MAX_WAIT_COUNT == 64usize,
{
    assert((1u32 << 0) == 1u32) by (bit_vector);
    assert((1u32 << 1) == 2u32) by (bit_vector);
}

} // verus!

fn main() {}
