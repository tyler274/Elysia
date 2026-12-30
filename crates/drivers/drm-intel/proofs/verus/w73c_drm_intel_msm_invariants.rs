// Unbounded Verus invariants for Wave 73 Track 73C (`DAB-1278`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub const XE_MAX_FENCE_POLL_ITERS: u32 = 1024;
pub const XE_MAX_GUC_FW_BYTES: u64 = 16_777_216;
pub const XE_MAX_BO_BYTES: u64 = 17_179_869_184;
pub const MSM_MAX_FENCE_POLL_ITERS: u32 = 1024;
pub const MSM_MAX_GMU_FW_BYTES: u64 = 8_388_608;
pub const MSM_MAX_BO_BYTES: u64 = 8_589_934_592;

pub fn check_xe_mmio_u32(val: u32) -> (ok: bool)
    ensures
        ok == (val != 0xFFFF_FFFFu32),
{
    val != 0xFFFF_FFFFu32
}

pub fn check_msm_mmio_u32(val: u32) -> (ok: bool)
    ensures
        ok == (val != 0xFFFF_FFFFu32),
{
    val != 0xFFFF_FFFFu32
}

pub fn validate_aperture_window(
    base_addr: u64,
    byte_len: u64,
    fw_cap: u64,
    aper_base: u64,
    aper_len: u64,
) -> (ok: bool)
    ensures
        ok ==> (
            aper_base != 0xFFFF_FFFF_FFFF_FFFFu64
            && aper_len > 0
            && aper_len != 0xFFFF_FFFF_FFFF_FFFFu64
            && base_addr != 0xFFFF_FFFF_FFFF_FFFFu64
            && byte_len > 0
            && byte_len <= fw_cap
            && (aper_base as int) + (aper_len as int) <= (u64::MAX as int)
            && (base_addr as int) >= (aper_base as int)
            && (base_addr as int) + (byte_len as int) <= (aper_base as int) + (aper_len as int)
        ),
{
    if aper_base == 0xFFFF_FFFF_FFFF_FFFFu64
        || aper_len == 0
        || aper_len == 0xFFFF_FFFF_FFFF_FFFFu64
    {
        return false;
    }
    if base_addr == 0xFFFF_FFFF_FFFF_FFFFu64 || byte_len == 0 || byte_len > fw_cap {
        return false;
    }
    if aper_len > u64::MAX - aper_base || byte_len > u64::MAX - base_addr {
        return false;
    }
    let aper_end = aper_base + aper_len;
    let end = base_addr + byte_len;
    base_addr >= aper_base && end <= aper_end
}

pub fn theorem_xe_msm_bounds()
    ensures
        XE_MAX_FENCE_POLL_ITERS == 1024,
        MSM_MAX_FENCE_POLL_ITERS == 1024,
        XE_MAX_GUC_FW_BYTES == 16 * 1024 * 1024,
        MSM_MAX_GMU_FW_BYTES == 8 * 1024 * 1024,
        XE_MAX_BO_BYTES == 16 * 1024 * 1024 * 1024,
        MSM_MAX_BO_BYTES == 8 * 1024 * 1024 * 1024,
{
}

fn main() {}

} // verus!
