// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Wave 73G (DAB-1282 / DAB-1213): Pure-Verus invariants for FAT32 LFN ceiling
// and cycle termination bound, overlayfs entry-name validation, inotify queue
// and watch-descriptor bounds, and cmsghdr alignment bounds. Zero escapes.

use vstd::prelude::*;

verus! {

pub const MAX_LFN_CHARS: usize = 260;
pub const MAX_QUEUED_EVENTS: usize = 16384;
pub const CMSGHDR_SIZE: usize = 16;
pub const CMSG_ALIGN_BYTES: usize = 8;

// ---------------------------------------------------------------------------
// 1. FAT32 cluster-chain step bound & LFN length ceiling (CWE-835 / CWE-400)
// ---------------------------------------------------------------------------

pub open spec fn fat_step_next_remaining(steps_left: nat) -> nat {
    if steps_left > 0nat {
        (steps_left - 1nat) as nat
    } else {
        0nat
    }
}

pub open spec fn fat_lfn_len_after(accepted_entries: nat) -> nat {
    accepted_entries * 13nat
}

pub open spec fn fat_lfn_accepts_next(cur_len: nat) -> bool {
    cur_len + 13nat <= MAX_LFN_CHARS as nat
}

proof fn fat_chain_terminates_and_lfn_bounded(steps_left: nat, accepted: nat)
    requires
        accepted <= 20nat,
    ensures
        steps_left > 0nat ==> fat_step_next_remaining(steps_left) < steps_left,
        fat_lfn_len_after(accepted) <= MAX_LFN_CHARS as nat,
        accepted < 20nat ==> fat_lfn_accepts_next(fat_lfn_len_after(accepted)),
        !fat_lfn_accepts_next(fat_lfn_len_after(20nat)),
{
    assert(fat_lfn_len_after(20nat) == 260nat);
}

// ---------------------------------------------------------------------------
// 2. Overlayfs whiteout & traversal rejection (CWE-22)
// ---------------------------------------------------------------------------

pub open spec fn has_whiteout_prefix(len: nat, b0: u8, b1: u8, b2: u8, b3: u8) -> bool {
    len >= 4nat && b0 == b'.' && b1 == b'w' && b2 == b'h' && b3 == b'.'
}

pub open spec fn is_dot_or_dotdot(len: nat, b0: u8, b1: u8) -> bool {
    (len == 1nat && b0 == b'.') || (len == 2nat && b0 == b'.' && b1 == b'.')
}

pub open spec fn overlay_prefix_valid(len: nat, b0: u8, b1: u8, b2: u8, b3: u8) -> bool {
    len > 0nat && !is_dot_or_dotdot(len, b0, b1) && !has_whiteout_prefix(len, b0, b1, b2, b3)
}

proof fn overlay_rejects_whiteout_and_dotdot(len: nat, b0: u8, b1: u8, b2: u8, b3: u8)
    ensures
        !overlay_prefix_valid(4nat, b'.', b'w', b'h', b'.'),
        !overlay_prefix_valid(2nat, b'.', b'.', 0u8, 0u8),
        !overlay_prefix_valid(1nat, b'.', 0u8, 0u8, 0u8),
        !overlay_prefix_valid(0nat, 0u8, 0u8, 0u8, 0u8),
        overlay_prefix_valid(len, b0, b1, b2, b3) && len >= 4nat
            ==> (b0 != b'.' || b1 != b'w' || b2 != b'h' || b3 != b'.'),
{
}

// ---------------------------------------------------------------------------
// 3. Inotify queue ceiling & watch descriptor non-collision (CWE-190 / CWE-400)
// ---------------------------------------------------------------------------

pub open spec fn inotify_next_queue_len(cur_len: nat, already_overflowed: bool) -> nat {
    if cur_len >= MAX_QUEUED_EVENTS as nat {
        if already_overflowed {
            cur_len
        } else {
            cur_len + 1nat
        }
    } else {
        cur_len + 1nat
    }
}

proof fn inotify_queue_bounded_with_single_overflow(cur_len: nat, already_overflowed: bool)
    requires
        cur_len <= MAX_QUEUED_EVENTS as nat + 1nat,
        cur_len > MAX_QUEUED_EVENTS as nat ==> already_overflowed,
    ensures
        inotify_next_queue_len(cur_len, already_overflowed) <= MAX_QUEUED_EVENTS as nat + 1nat,
{
}

pub open spec fn inotify_alloc_wd_ok(next_wd: int) -> bool {
    next_wd >= 1int && next_wd < 0x7FFF_FFFFint
}

proof fn inotify_wd_strictly_increases(next_wd: int)
    requires
        inotify_alloc_wd_ok(next_wd),
    ensures
        next_wd + 1int > next_wd,
        next_wd + 1int <= 0x7FFF_FFFFint,
{
}

// ---------------------------------------------------------------------------
// 4. Net-msg CMSG alignment & short-buffer encoding bounds (CWE-120 / CWE-190)
// ---------------------------------------------------------------------------

pub open spec fn aligned_up_8(len: int) -> int {
    ((len + 7int) / 8int) * 8int
}

proof fn cmsg_align_monotonic_and_bounded(len: int)
    requires
        len >= 0int,
    ensures
        aligned_up_8(len) >= len,
        aligned_up_8(len) - len < CMSG_ALIGN_BYTES as int,
        aligned_up_8(len) % (CMSG_ALIGN_BYTES as int) == 0int,
{
}

fn main() {}

} // verus!
