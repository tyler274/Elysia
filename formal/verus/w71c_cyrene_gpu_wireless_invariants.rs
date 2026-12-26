// Unbounded Verus invariants for Wave 71 Track 71C (`DAB-371`, `DAB-221`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub const AD102_MAX_GSP_INIT_POLLS: u32 = 1024;
pub const MAX_AMD_DOORBELL_OFFSET: u32 = 0x1000;
pub const MAX_NV_MINOR: u32 = 7;
pub const WIFI7_MAX_MLO_LINKS: u8 = 3;
pub const WIFI7_MAX_FRAME_BYTES: usize = 2304;
pub const WIFI7_6GHZ_MIN_FREQ_MHZ: u16 = 5955;
pub const WIFI7_6GHZ_MAX_FREQ_MHZ: u16 = 7115;

#[derive(PartialEq, Eq, Structural)]
pub enum Ad102ExportPhase {
    Booting,
    InitDone,
    FaultLatched,
}

pub open spec fn spec_can_acquire_export(phase: Ad102ExportPhase) -> bool {
    phase == Ad102ExportPhase::InitDone
}

pub fn validate_prime_export_ioctl(
    dev_minor: u32,
    flags: u32,
    valid_mask: u32,
    bar_status_u32: u32,
) -> (ok: bool)
    ensures
        ok == (
            bar_status_u32 != 0xFFFF_FFFFu32
            && dev_minor <= MAX_NV_MINOR
            && (flags & !valid_mask) == 0
        ),
{
    if bar_status_u32 == 0xFFFF_FFFFu32 {
        return false;
    }
    if dev_minor > MAX_NV_MINOR {
        return false;
    }
    (flags & !valid_mask) == 0
}

pub fn validate_amd_doorbell(
    ring_depth_dw: u32,
    rptr_dw: u32,
    wptr_dw: u32,
    doorbell_offset: u32,
) -> (ok: bool)
    ensures
        ok ==> (
            ring_depth_dw >= 2
            && rptr_dw != 0xFFFF_FFFFu32
            && wptr_dw != 0xFFFF_FFFFu32
            && rptr_dw < ring_depth_dw
            && wptr_dw < ring_depth_dw
            && doorbell_offset < MAX_AMD_DOORBELL_OFFSET
        ),
{
    if ring_depth_dw < 2 {
        return false;
    }
    if rptr_dw == 0xFFFF_FFFFu32
        || wptr_dw == 0xFFFF_FFFFu32
        || doorbell_offset == 0xFFFF_FFFFu32
    {
        return false;
    }
    rptr_dw < ring_depth_dw
        && wptr_dw < ring_depth_dw
        && doorbell_offset < MAX_AMD_DOORBELL_OFFSET
}

pub fn validate_wifi7_6ghz_mlo_frame(
    link_count: u8,
    freq_mhz: u16,
    hdr_len: usize,
    payload_len: usize,
    buf_len: usize,
) -> (ok: bool)
    ensures
        ok ==> (
            link_count >= 1
            && link_count <= WIFI7_MAX_MLO_LINKS
            && freq_mhz >= WIFI7_6GHZ_MIN_FREQ_MHZ
            && freq_mhz <= WIFI7_6GHZ_MAX_FREQ_MHZ
            && hdr_len > 0
            && (hdr_len as int) + (payload_len as int) <= (WIFI7_MAX_FRAME_BYTES as int)
            && (hdr_len as int) + (payload_len as int) <= (buf_len as int)
        ),
{
    if link_count == 0 || link_count > WIFI7_MAX_MLO_LINKS {
        return false;
    }
    if freq_mhz < WIFI7_6GHZ_MIN_FREQ_MHZ || freq_mhz > WIFI7_6GHZ_MAX_FREQ_MHZ {
        return false;
    }
    if hdr_len == 0 || hdr_len > WIFI7_MAX_FRAME_BYTES {
        return false;
    }
    if payload_len > WIFI7_MAX_FRAME_BYTES - hdr_len {
        return false;
    }
    let total = hdr_len + payload_len;
    total <= buf_len
}

pub fn theorem_ad102_export_phase_and_constants()
    ensures
        !spec_can_acquire_export(Ad102ExportPhase::Booting),
        spec_can_acquire_export(Ad102ExportPhase::InitDone),
        !spec_can_acquire_export(Ad102ExportPhase::FaultLatched),
        AD102_MAX_GSP_INIT_POLLS == 1024,
        MAX_AMD_DOORBELL_OFFSET == 0x1000,
        MAX_NV_MINOR == 7,
        WIFI7_MAX_MLO_LINKS == 3,
        WIFI7_MAX_FRAME_BYTES == 2304,
{
}

fn main() {}

} // verus!
