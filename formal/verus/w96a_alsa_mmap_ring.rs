// Standalone Verus model for Wave 96 Track 96A (`DAB-1684`):
// Linux ALSA PCM zero-copy `mmap` ring layout, wraparound-safe monotonic
// `appl_ptr`/`hw_ptr` boundary arithmetic, and period-crossing readiness latch.

use vstd::prelude::*;

verus! {

pub const ALSA_MMAP_MAX_CHANNELS: u16 = 32;
pub const ALSA_MMAP_MAX_SAMPLE_BYTES: u16 = 8;
pub const ALSA_MMAP_MAX_BUFFER_FRAMES: u64 = 1048576;
pub const SND_PCM_SYNC_PTR_SIZE: usize = 136;

pub proof fn lemma_sync_ptr_wire_contract()
    ensures
        SND_PCM_SYNC_PTR_SIZE == 136usize,
{
}

pub proof fn lemma_mmap_layout_bounds(
    channels: u16,
    sample_bytes: u16,
    period_frames: u64,
    buffer_frames: u64,
)
    requires
        channels >= 1u16 && channels <= ALSA_MMAP_MAX_CHANNELS,
        sample_bytes >= 1u16 && sample_bytes <= ALSA_MMAP_MAX_SAMPLE_BYTES,
        period_frames >= 1u64,
        buffer_frames >= period_frames && buffer_frames <= ALSA_MMAP_MAX_BUFFER_FRAMES,
    ensures
        (channels as u64) * (sample_bytes as u64) <= 256u64,
        buffer_frames <= 1048576u64,
{
    assert((channels as u64) * (sample_bytes as u64) <= 256u64) by (nonlinear_arith)
        requires
            channels <= ALSA_MMAP_MAX_CHANNELS,
            sample_bytes <= ALSA_MMAP_MAX_SAMPLE_BYTES;
}

pub proof fn lemma_advance_ptr_in_bounds(ptr: u64, delta: u64, boundary: u64)
    requires
        boundary > 0u64,
        ptr < boundary,
        delta < boundary,
    ensures
        ({
            let rem = boundary - ptr;
            if delta < rem { ptr + delta } else { delta - rem }
        }) < boundary,
{
}

pub proof fn lemma_avail_bounded(diff: u64, buffer_frames: u64)
    requires
        buffer_frames > 0u64,
    ensures
        (if diff > buffer_frames { buffer_frames } else { diff }) <= buffer_frames,
        (if diff >= buffer_frames { 0int } else { buffer_frames - diff }) <= buffer_frames as int,
{
}

pub proof fn lemma_readiness_mark_sets_bit(word: u64)
    ensures
        (((word & !1u64) | 1u64) & 1u64) == 1u64,
{
    assert((((word & !1u64) | 1u64) & 1u64) == 1u64) by (bit_vector);
}

fn main() {}

} // verus!
