//! Verus formal invariants for Wave 71 Track 71D (`DAB-228`, `DAB-1213`):
//! Cyrene A/V stack safeguards covering UAC2 clock-selector and isochronous
//! packet bounds, PCIe HDA DMA alignment and poison rejection, UVC probe and
//! frame-size bounds, and generation-tagged `v4l2loopback` ABA safety.

use vstd::prelude::*;

verus! {

/// Mirrors `media::cyrene_av::uac2::UAC2_MAX_CLOCK_SELECTOR_PINS`.
pub const UAC2_MAX_CLOCK_SELECTOR_PINS: u8 = 8;
/// Mirrors `media::cyrene_av::uac2::UAC2_MAX_ISOCH_PACKET_BYTES`.
pub const UAC2_MAX_ISOCH_PACKET_BYTES: usize = 1024;
/// Mirrors `media::cyrene_av::hda::HDA_MMIO_POISON_U32`.
pub const HDA_MMIO_POISON_U32: u32 = 4_294_967_295u32;
/// Mirrors `media::cyrene_av::hda::HDA_DMA_ALIGN_BYTES`.
pub const HDA_DMA_ALIGN_BYTES: u64 = 128;
/// Mirrors `media::cyrene_av::uvc::UVC_MAX_FRAME_BYTES`.
pub const UVC_MAX_FRAME_BYTES: u32 = 33_554_432u32;
/// Mirrors `media::cyrene_av::uvc::UVC_MIN_FRAME_INTERVAL_100NS`.
pub const UVC_MIN_FRAME_INTERVAL_100NS: u32 = 41_666u32;

pub open spec fn clock_selector_ok(num_pins: u8, selected_pin: u8) -> bool {
    1 <= num_pins && num_pins <= UAC2_MAX_CLOCK_SELECTOR_PINS
        && 1 <= selected_pin && selected_pin <= num_pins
}

pub open spec fn isoch_packet_ok(frame_bytes: usize, frames: usize) -> bool {
    frame_bytes >= 1 && frames >= 1
        && (frame_bytes as nat * frames as nat) <= UAC2_MAX_ISOCH_PACKET_BYTES as nat
}

pub open spec fn hda_dma_ring_ok(phys_addr: u64, entries: usize, entry_bytes: usize) -> bool {
    phys_addr != 0
        && phys_addr != u64::MAX
        && phys_addr != HDA_MMIO_POISON_U32 as u64
        && (phys_addr % HDA_DMA_ALIGN_BYTES) == 0
        && (entries == 2 || entries == 16 || entries == 256)
        && entry_bytes >= 1
        && (phys_addr as nat + (entries as nat * entry_bytes as nat)) <= u64::MAX as nat
}

pub open spec fn hda_ptr_ok(raw_ptr: u32, entries: usize) -> bool {
    raw_ptr != HDA_MMIO_POISON_U32
        && (entries == 2 || entries == 16 || entries == 256)
        && (raw_ptr as usize) < entries
}

pub open spec fn uvc_frame_bytes_ok(width: u32, height: u32, bpp: u32) -> bool {
    width >= 1 && height >= 1 && bpp >= 1
        && (width as nat * height as nat * bpp as nat) <= UVC_MAX_FRAME_BYTES as nat
}

pub open spec fn aba_token_matches(slot_gen: u64, token_gen: u64) -> bool {
    slot_gen == token_gen
}

proof fn lemma_clock_selector_bounded(num_pins: u8, selected_pin: u8)
    requires
        clock_selector_ok(num_pins, selected_pin),
    ensures
        1 <= selected_pin && selected_pin <= UAC2_MAX_CLOCK_SELECTOR_PINS,
{
}

proof fn lemma_isoch_packet_no_overflow(frame_bytes: usize, frames: usize)
    requires
        isoch_packet_ok(frame_bytes, frames),
    ensures
        (frame_bytes as nat * frames as nat) <= UAC2_MAX_ISOCH_PACKET_BYTES as nat,
{
}

proof fn lemma_hda_poison_and_alignment(phys_addr: u64, entries: usize, entry_bytes: usize)
    ensures
        !hda_dma_ring_ok(HDA_MMIO_POISON_U32 as u64, entries, entry_bytes),
        !hda_dma_ring_ok(u64::MAX, entries, entry_bytes),
        !hda_ptr_ok(HDA_MMIO_POISON_U32, entries),
        hda_dma_ring_ok(phys_addr, entries, entry_bytes)
            ==> (phys_addr % HDA_DMA_ALIGN_BYTES) == 0,
{
}

proof fn lemma_uvc_frame_no_overflow(width: u32, height: u32, bpp: u32)
    requires
        uvc_frame_bytes_ok(width, height, bpp),
    ensures
        (width as nat * height as nat * bpp as nat) <= UVC_MAX_FRAME_BYTES as nat,
{
}

proof fn lemma_aba_monotonic_gen_rejects_stale(old_gen: u64, cur_gen: u64)
    requires
        old_gen < cur_gen,
    ensures
        !aba_token_matches(cur_gen, old_gen),
{
}

proof fn lemma_non_vacuity()
    ensures
        clock_selector_ok(2, 1),
        !clock_selector_ok(2, 3),
        isoch_packet_ok(12, 48),
        !isoch_packet_ok(12, 100),
        hda_dma_ring_ok(0x1000_0000u64, 256, 8),
        !hda_dma_ring_ok(0x1000_0040u64, 256, 8),
        hda_ptr_ok(15, 16),
        uvc_frame_bytes_ok(1920, 1080, 2),
        !uvc_frame_bytes_ok(16384, 16384, 4),
        aba_token_matches(2, 2),
        !aba_token_matches(2, 1),
{
}

} // verus!

fn main() {}
