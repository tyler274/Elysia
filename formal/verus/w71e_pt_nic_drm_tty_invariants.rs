// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Wave 71E (DAB-1259 / DAB-1213): Pure-Verus inductive and fail-closed
// specifications for NIC poison-read handling, monotonic MSI-X drain watermark,
// DRM framebuffer overflow checks, TTY canonical buffer bounds, and input
// bitset/queue bounds. Zero verification escapes.

use vstd::prelude::*;

verus! {

pub const MAX_FB_DIMENSION: u32 = 16384;
pub const U32_MAX_VAL: u32 = 0xFFFF_FFFF;
pub const U8_MAX_VAL: u8 = 0xFF;

// ---------------------------------------------------------------------------
// 1. RTL8126 MMIO all-ones poison read fail-closed invariants (DAB-1213)
// ---------------------------------------------------------------------------

pub open spec fn decode_phy_status_link_up(raw: u32) -> bool {
    if raw == U32_MAX_VAL {
        false
    } else {
        (raw & 2u32) != 0u32
    }
}

pub open spec fn decode_phyar_valid(raw: u32) -> bool {
    if raw == U32_MAX_VAL {
        false
    } else {
        (raw & (1u32 << 31)) != 0u32
    }
}

pub open spec fn ack_isr_writes_back(pending: u32) -> bool {
    pending != 0u32 && pending != U32_MAX_VAL
}

pub open spec fn poll_reset_poisoned(chip_cmd: u8) -> bool {
    chip_cmd == U8_MAX_VAL
}

proof fn poison_reads_fail_closed_nic()
    ensures
        !decode_phy_status_link_up(U32_MAX_VAL),
        !decode_phyar_valid(U32_MAX_VAL),
        !ack_isr_writes_back(U32_MAX_VAL),
        !ack_isr_writes_back(0u32),
        poll_reset_poisoned(U8_MAX_VAL),
{
}

// ---------------------------------------------------------------------------
// 2. MSI-X monotonic fetch_max drain watermark (CWE-362)
// ---------------------------------------------------------------------------

pub open spec fn drain_step_next_watermark(prev_drained: nat, observed_events: nat) -> nat {
    if observed_events > prev_drained {
        observed_events
    } else {
        prev_drained
    }
}

pub open spec fn drain_step_delta(prev_drained: nat, observed_events: nat) -> nat {
    if observed_events > prev_drained {
        (observed_events - prev_drained) as nat
    } else {
        0nat
    }
}

proof fn concurrent_drain_watermark_monotonic_and_conserving(
    prev: nat,
    t1_obs: nat,
    t2_obs: nat,
    total_events: nat,
)
    requires
        prev <= total_events,
        t1_obs <= total_events,
        t2_obs <= total_events,
    ensures
        drain_step_next_watermark(prev, t1_obs) >= prev,
        drain_step_next_watermark(prev, t1_obs) <= total_events,
        drain_step_next_watermark(drain_step_next_watermark(prev, t1_obs), t2_obs)
            >= drain_step_next_watermark(prev, t1_obs),
        drain_step_next_watermark(drain_step_next_watermark(prev, t1_obs), t2_obs)
            <= total_events,
        prev + drain_step_delta(prev, t1_obs)
            + drain_step_delta(drain_step_next_watermark(prev, t1_obs), t2_obs)
            == drain_step_next_watermark(drain_step_next_watermark(prev, t1_obs), t2_obs),
{
}

// ---------------------------------------------------------------------------
// 3. DRM KMS register_fb overflow-free dimension & stride bounds (CWE-190)
// ---------------------------------------------------------------------------

pub open spec fn fb_dims_valid(width: u32, height: u32, pitch: u32) -> bool {
    width > 0u32
        && height > 0u32
        && pitch > 0u32
        && width <= MAX_FB_DIMENSION
        && height <= MAX_FB_DIMENSION
        && pitch >= width
        && (pitch as int) * (height as int) <= (U32_MAX_VAL as int)
}

proof fn fb_dims_valid_implies_no_u32_overflow(width: u32, height: u32, pitch: u32)
    requires
        fb_dims_valid(width, height, pitch),
    ensures
        (width as int) * (height as int) <= (pitch as int) * (height as int),
        (pitch as int) * (height as int) <= (U32_MAX_VAL as int),
{
    assert((width as int) <= (pitch as int));
    assert((height as int) >= 1int);
    vstd::arithmetic::mul::lemma_mul_inequality(width as int, pitch as int, height as int);
}

// ---------------------------------------------------------------------------
// 4. TTY LineEditor strict capacity ceiling on normal bytes and newlines (CWE-400)
// ---------------------------------------------------------------------------

pub open spec fn line_editor_next_len(cur_len: nat, max_cap: nat, is_erase: bool, is_kill: bool) -> nat {
    if is_kill {
        0nat
    } else if is_erase {
        if cur_len > 0nat { (cur_len - 1nat) as nat } else { 0nat }
    } else if cur_len < max_cap {
        cur_len + 1nat
    } else {
        cur_len
    }
}

proof fn line_editor_len_inductive_bound(cur_len: nat, max_cap: nat, is_erase: bool, is_kill: bool)
    requires
        cur_len <= max_cap,
    ensures
        line_editor_next_len(cur_len, max_cap, is_erase, is_kill) <= max_cap,
{
}

// ---------------------------------------------------------------------------
// 5. Input set_key_bit overflow-free index & BoundedEventQueue drop-oldest (CWE-190/400)
// ---------------------------------------------------------------------------

pub open spec fn key_bit_in_bounds(bit: int, words_len: int) -> bool {
    words_len >= 0 && bit >= 0 && (bit / 64) < words_len
}

pub open spec fn queue_next_len(cur_len: nat, incoming: nat, cap: nat) -> nat {
    if cap == 0nat {
        0nat
    } else if incoming >= cap {
        cap
    } else if cur_len + incoming > cap {
        cap
    } else {
        cur_len + incoming
    }
}

proof fn input_bitset_and_queue_bounded(bit: int, words_len: int, cur_len: nat, incoming: nat, cap: nat)
    requires
        cur_len <= cap,
    ensures
        key_bit_in_bounds(bit, words_len) ==> (0 <= bit / 64 && bit / 64 < words_len),
        queue_next_len(cur_len, incoming, cap) <= cap,
{
}

fn main() {}

} // verus!
