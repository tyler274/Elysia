// Standalone Verus formal model for Wave 95 Track 95A (DAB-1674, M36.1):
// Atomic KMS VRR_ENABLED range bounds, HDR_OUTPUT_METADATA static metadata
// invariants, and strict monotonic DRM_SYNCOBJ_TIMELINE signal/transfer checks.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const MAX_VRR_REFRESH_HZ: u16 = 1_000u16;
pub const MAX_HDR_PRIMARY_COORD: u16 = 50_000u16;
pub const MAX_HDR_LUMINANCE_NITS: u16 = 10_000u16;

pub open spec fn spec_vrr_valid(enabled: bool, target_hz: u16, min_hz: u16, max_hz: u16) -> bool {
    min_hz >= 1 && max_hz >= min_hz && max_hz <= MAX_VRR_REFRESH_HZ
        && (!enabled || (target_hz >= min_hz && target_hz <= max_hz))
}

pub fn check_vrr_config(enabled: bool, target_hz: u16, min_hz: u16, max_hz: u16) -> (ok: bool)
    ensures
        ok == spec_vrr_valid(enabled, target_hz, min_hz, max_hz),
{
    if min_hz == 0 || max_hz < min_hz || max_hz > MAX_VRR_REFRESH_HZ {
        return false;
    }
    if enabled && (target_hz < min_hz || target_hz > max_hz) {
        return false;
    }
    true
}

pub open spec fn spec_hdr_valid(
    max_prim: u16,
    max_lum: u16,
    min_millinits: u32,
    max_cll: u16,
    max_fall: u16,
) -> bool {
    max_prim <= MAX_HDR_PRIMARY_COORD
        && max_lum >= 1 && max_lum <= MAX_HDR_LUMINANCE_NITS
        && min_millinits <= (max_lum as u32) * 1_000u32
        && max_cll <= max_lum
        && max_fall <= max_cll
}

pub fn check_hdr_metadata(
    max_prim: u16,
    max_lum: u16,
    min_millinits: u32,
    max_cll: u16,
    max_fall: u16,
) -> (ok: bool)
    ensures
        ok == spec_hdr_valid(max_prim, max_lum, min_millinits, max_cll, max_fall),
{
    if max_prim > MAX_HDR_PRIMARY_COORD {
        return false;
    }
    if max_lum == 0 || max_lum > MAX_HDR_LUMINANCE_NITS {
        return false;
    }
    let max_millinits: u32 = (max_lum as u32) * 1_000u32;
    if min_millinits > max_millinits {
        return false;
    }
    if max_cll > max_lum {
        return false;
    }
    if max_fall > max_cll {
        return false;
    }
    true
}

pub open spec fn spec_signal_strictly_advances(cur: u64, next: u64) -> bool {
    next > 0 && next > cur
}

pub fn check_signal_monotonic(cur: u64, next: u64) -> (ok: bool)
    ensures
        ok == spec_signal_strictly_advances(cur, next),
{
    next != 0 && next > cur
}

pub fn check_transfer_monotonic(
    src_signaled: u64,
    dst_signaled: u64,
    src_point: u64,
    dst_point: u64,
    flags: u32,
) -> (ok: bool)
    ensures
        ok == (flags == 0 && src_point > 0 && dst_point > 0
            && src_signaled >= src_point && dst_point > dst_signaled),
{
    flags == 0 && src_point != 0 && dst_point != 0
        && src_signaled >= src_point && dst_point > dst_signaled
}

pub proof fn proof_vrr_hdr_and_timeline_reject_invalid()
    ensures
        !spec_vrr_valid(true, 30, 48, 240),
        !spec_vrr_valid(true, 120, 144, 60),
        spec_vrr_valid(true, 120, 48, 240),
        !spec_hdr_valid(60_000, 1000, 50, 1000, 400),
        !spec_hdr_valid(35_400, 1000, 50, 1000, 1200),
        spec_hdr_valid(35_400, 1000, 50, 1000, 400),
        !spec_signal_strictly_advances(4, 0),
        !spec_signal_strictly_advances(4, 4),
        spec_signal_strictly_advances(4, 7),
{
}

} // verus!

fn main() {}
