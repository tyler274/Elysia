// Standalone Verus formal model for Wave 98 Track 98A (DAB-1716):
// Native Windows/GDK kernel primitives (Fast-VEH, dual FS_BASE/GS_BASE &
// aarch64 TPIDR, VirtualAlloc2/MEM_WRITE_WATCH, IOCP/SRWLock, DirectStorage
// P2P/ZFS case-insensitive hook, DualSense RT hidraw, and D3DKMT pacing).

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const MAX_VEH_NESTED_DEPTH: u8 = 16u8;
pub const VEH_USER_RFLAGS_MASK: u64 = 0x0000_0000_0000_0CD5u64;
pub const WIN_PAGE_SIZE: u64 = 4_096u64;
pub const MAX_PLACEHOLDER_REGIONS: usize = 512usize;
pub const MAX_WRITE_WATCH_PAGES: usize = 4_096usize;
pub const MAX_IOCP_ENTRIES: usize = 1_024usize;
pub const MAX_SRWLOCK_SPIN_ITERS: u32 = 64u32;
pub const MAX_DIRECTSTORAGE_QUEUE_DEPTH: usize = 256usize;
pub const DIRECTSTORAGE_DMA_ALIGN: u64 = 4_096u64;
pub const DUALSENSE_INPUT_REPORT_BYTES: usize = 64usize;
pub const DUALSENSE_OUTPUT_REPORT_BYTES: usize = 48usize;
pub const MAX_DUALSENSE_QUEUE_DEPTH: usize = 64usize;
pub const MIN_VRR_PERIOD_NS: u64 = 1_000_000u64;
pub const MAX_VRR_PERIOD_NS: u64 = 41_666_667u64;
pub const MAX_HDR10_NITS: u32 = 10_000u32;

pub fn check_veh_depth(depth: u8) -> (ok: bool)
    ensures
        ok == (depth < MAX_VEH_NESTED_DEPTH),
{
    depth < MAX_VEH_NESTED_DEPTH
}

pub fn mask_veh_user_rflags(raw: u64) -> (safe: u64)
    ensures
        (safe & !VEH_USER_RFLAGS_MASK) == 0x2u64,
{
    let out = (raw & VEH_USER_RFLAGS_MASK) | 0x2u64;
    proof {
        assert((((raw & 0x0CD5u64) | 0x2u64) & !0x0CD5u64) == 0x2u64) by (bit_vector);
    }
    out
}

pub fn check_win_page_range(base: u64, len: u64) -> (ok: bool)
    ensures
        ok == (len > 0u64
            && (base & ((WIN_PAGE_SIZE - 1u64) as u64)) == 0u64
            && (len & ((WIN_PAGE_SIZE - 1u64) as u64)) == 0u64
            && (base as int) + (len as int) <= u64::MAX as int),
{
    if len == 0u64
        || (base & (WIN_PAGE_SIZE - 1u64)) != 0u64
        || (len & (WIN_PAGE_SIZE - 1u64)) != 0u64
    {
        return false;
    }
    base.checked_add(len).is_some()
}

pub fn check_direct_scanout_bounds(
    prev_id: u64,
    next_id: u64,
    prev_ns: u64,
    next_ns: u64,
    vrr_ns: u64,
    nits: u32,
) -> (ok: bool)
    ensures
        ok == (next_id > prev_id
            && next_ns >= prev_ns
            && vrr_ns >= MIN_VRR_PERIOD_NS
            && vrr_ns <= MAX_VRR_PERIOD_NS
            && nits <= MAX_HDR10_NITS),
{
    next_id > prev_id
        && next_ns >= prev_ns
        && vrr_ns >= MIN_VRR_PERIOD_NS
        && vrr_ns <= MAX_VRR_PERIOD_NS
        && nits <= MAX_HDR10_NITS
}

pub fn srwlock_should_yield(attempt: u32) -> (yield_now: bool)
    ensures
        yield_now == (attempt >= MAX_SRWLOCK_SPIN_ITERS),
{
    attempt >= MAX_SRWLOCK_SPIN_ITERS
}

pub proof fn proof_constants_consistent()
    ensures
        MAX_VEH_NESTED_DEPTH == 16u8,
        VEH_USER_RFLAGS_MASK == 0x0CD5u64,
        WIN_PAGE_SIZE == 4_096u64,
        MAX_PLACEHOLDER_REGIONS == 512usize,
        MAX_WRITE_WATCH_PAGES == 4_096usize,
        MAX_IOCP_ENTRIES == 1_024usize,
        MAX_SRWLOCK_SPIN_ITERS == 64u32,
        MAX_DIRECTSTORAGE_QUEUE_DEPTH == 256usize,
        DIRECTSTORAGE_DMA_ALIGN == 4_096u64,
        DUALSENSE_INPUT_REPORT_BYTES == 64usize,
        DUALSENSE_OUTPUT_REPORT_BYTES == 48usize,
        MAX_DUALSENSE_QUEUE_DEPTH == 64usize,
        MIN_VRR_PERIOD_NS == 1_000_000u64,
        MAX_VRR_PERIOD_NS == 41_666_667u64,
        MAX_HDR10_NITS == 10_000u32,
{
}

} // verus!

fn main() {}
