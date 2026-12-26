// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus SMT proofs for `rdma-core` ABI compatibility layer
//! (`crates/net/rdma/src/rdma_core_abi.rs`, `DAB-358`, `[M6.6b]`).
//!
//! Zero escapes (`assume` / `admit` / `external_body` / `unsafe` / `axiom`).

use vstd::prelude::*;

verus! {

// Transport IDs: 2 = RC, 3 = UC, 4 = UD.
// QP states: 0 = Reset, 1 = Init, 2 = Rtr, 3 = Rts, 4 = Sqd, 5 = Sqe, 6 = Err.
pub open spec fn qp_step_valid(qp_type: nat, cur: nat, next: nat) -> bool {
    next == 0 || next == 6
        || (cur == 0 && next == 1)
        || (cur == 1 && (next == 1 || next == 2))
        || (cur == 2 && next == 3)
        || (cur == 3 && (next == 3 || next == 4))
        || (cur == 4 && (next == 4 || next == 3))
        || (qp_type != 2 && ((cur == 3 && next == 5) || (cur == 5 && next == 3)))
}

pub proof fn proof_rc_never_enters_sqe(cur: nat)
    ensures
        !qp_step_valid(2, cur, 5),
{
}

pub proof fn proof_reset_cannot_skip_to_rts(qp_type: nat)
    ensures
        !qp_step_valid(qp_type, 0, 3),
{
}

pub proof fn proof_err_and_reset_always_reachable(qp_type: nat, cur: nat)
    ensures
        qp_step_valid(qp_type, cur, 0),
        qp_step_valid(qp_type, cur, 6),
{
}

pub open spec fn qp_gen_next(g: nat, max_g: nat) -> nat {
    if g >= max_g { 1 } else { g + 1 }
}

pub proof fn proof_qp_gen_next_bounded_and_nonzero(g: nat, max_g: nat)
    requires
        max_g >= 1,
        1 <= g,
        g <= max_g,
    ensures
        1 <= qp_gen_next(g, max_g),
        qp_gen_next(g, max_g) <= max_g,
        max_g > 1 ==> qp_gen_next(g, max_g) != g,
{
}

pub open spec fn nla_aligned_len(payload: nat) -> nat {
    let raw = payload + 4;
    let rem = raw % 4;
    if rem == 0 { raw } else { (raw + (4 - rem)) as nat }
}

pub proof fn proof_nla_aligned_len_sound(payload: nat)
    ensures
        nla_aligned_len(payload) >= payload + 4,
        nla_aligned_len(payload) % 4 == 0,
{
}

pub proof fn proof_rdma_core_abi_non_vacuous_witnesses()
    ensures
        qp_step_valid(2, 0, 1),
        qp_step_valid(2, 1, 2),
        qp_step_valid(2, 2, 3),
        !qp_step_valid(2, 3, 5),
        qp_step_valid(3, 3, 5),
        qp_step_valid(4, 5, 3),
        nla_aligned_len(1) == 8,
        nla_aligned_len(4) == 8,
        nla_aligned_len(5) == 12,
{
}

} // verus!

fn main() {}
