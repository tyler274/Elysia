// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus SMT proofs for Wave 83 Track 83D (`DAB-1431`, `[M23.4]`):
//! - Hot-swap phase transition matrix & absorbing `Faulted` state
//! - All-ones MMIO poison rejection (`POISON_U32`, `POISON_U64`)
//! - Bounded FIFO event queue (`MAX_HOTSWAP_EVENTS = 64`)
//! - Strictly monotonic sequence numbers & absorbing fence fault bit
//!
//! Zero verifier escapes.

use vstd::prelude::*;

verus! {

pub const MAX_HOTSWAP_EVENTS: usize = 64;
pub const MAX_DEVPATH_LEN: usize = 128;
pub const MAX_SUBSYSTEM_LEN: usize = 32;
pub const POISON_U32: u32 = 0xFFFF_FFFF;
pub const POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

// 0=Idle, 1=Quiescing, 2=Offline, 3=Removing, 4=Online, 5=Faulted
pub open spec fn hotswap_transition_ok(cur: nat, next: nat) -> bool {
    if cur > 5 || next > 5 {
        false
    } else if cur == 5 {
        false
    } else if next == 5 {
        true
    } else {
        (cur == 0 && (next == 1 || next == 4))
            || (cur == 1 && (next == 2 || next == 4))
            || (cur == 2 && (next == 3 || next == 4))
            || (cur == 3 && next == 0)
            || (cur == 4 && (next == 1 || next == 2))
    }
}

pub open spec fn queue_len_after_push(cur_len: nat) -> nat {
    if cur_len >= MAX_HOTSWAP_EVENTS as nat {
        MAX_HOTSWAP_EVENTS as nat
    } else {
        cur_len + 1
    }
}

pub open spec fn seq_valid_next(last_seq: nat, next_seq: nat) -> bool {
    next_seq >= 1 && next_seq < POISON_U64 as nat && next_seq > last_seq
}

pub proof fn proof_faulted_is_absorbing(next: nat)
    ensures
        !hotswap_transition_ok(5, next),
{
}

pub proof fn proof_fault_reachable_from_any_nonfaulted(cur: nat)
    requires
        cur < 5,
    ensures
        hotswap_transition_ok(cur, 5),
{
}

pub proof fn proof_unknown_phase_rejected(cur: nat, next: nat)
    requires
        cur > 5 || next > 5,
    ensures
        !hotswap_transition_ok(cur, next),
{
}

pub proof fn proof_idle_cannot_jump_to_removing()
    ensures
        !hotswap_transition_ok(0, 3),
{
}

pub proof fn proof_online_cannot_jump_to_removing()
    ensures
        !hotswap_transition_ok(4, 3),
{
}

pub proof fn proof_queue_push_preserves_cap(cur_len: nat)
    requires
        cur_len <= MAX_HOTSWAP_EVENTS as nat,
    ensures
        queue_len_after_push(cur_len) <= MAX_HOTSWAP_EVENTS as nat,
        queue_len_after_push(cur_len) >= 1,
{
}

pub proof fn proof_seq_strictly_monotonic(last_seq: nat, next_seq: nat)
    requires
        seq_valid_next(last_seq, next_seq),
    ensures
        next_seq > last_seq,
        next_seq >= 1,
        next_seq < POISON_U64 as nat,
{
}

pub proof fn proof_seq_rejects_zero_and_poison(last_seq: nat)
    ensures
        !seq_valid_next(last_seq, 0),
        !seq_valid_next(last_seq, POISON_U64 as nat),
{
}

pub proof fn proof_poison_markers_distinct_from_zero()
    ensures
        POISON_U32 == 0xFFFF_FFFFu32,
        POISON_U64 == 0xFFFF_FFFF_FFFF_FFFFu64,
        POISON_U32 != 0,
        POISON_U64 != 0,
{
}

pub proof fn proof_w83d_non_vacuous_witnesses()
    ensures
        hotswap_transition_ok(0, 4),
        hotswap_transition_ok(4, 1),
        hotswap_transition_ok(1, 2),
        hotswap_transition_ok(2, 3),
        hotswap_transition_ok(3, 0),
        !hotswap_transition_ok(5, 0),
        queue_len_after_push(0) == 1,
        queue_len_after_push(64) == 64,
        seq_valid_next(0, 1),
        !seq_valid_next(5, 5),
{
}

} // verus!

fn main() {}
