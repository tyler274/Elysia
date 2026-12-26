// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus SMT proofs for Track 70D (`DAB-207`):
//! - Loopback peer transport/state/UD `qkey` validation (`validate_loopback_peer`)
//! - RoCEv2 `UC` / `UD` WR opcode restrictions (`RoceOpcode::for_wr`)
//! - `dma-buf` MR byte-range overflow bounds (`validate_dmabuf_range`)
//!
//! Zero verifier escapes.

use vstd::prelude::*;

verus! {

pub const IB_QPT_RC: u8 = 2;
pub const IB_QPT_UC: u8 = 3;
pub const IB_QPT_UD: u8 = 4;
pub const IB_WR_RDMA_READ: u32 = 4;

// Transport IDs matching `crates/net/rdma/src/loopback.rs`.
pub open spec fn is_supported_qp_type(t: nat) -> bool {
    t == IB_QPT_RC as nat || t == IB_QPT_UC as nat || t == IB_QPT_UD as nat
}

// `INIT(1) | RTR(2) | RTS(3) | SQD(4) | SQE(5)` permit receive.
pub open spec fn state_allows_recv(s: nat) -> bool {
    1 <= s && s <= 5
}

pub open spec fn validate_loopback_peer_spec(
    sender_type: nat,
    sender_qkey: nat,
    target_type: nat,
    target_state: nat,
    target_qkey: nat,
) -> bool {
    is_supported_qp_type(sender_type)
        && sender_type == target_type
        && state_allows_recv(target_state)
        && (sender_type != IB_QPT_UD as nat || sender_qkey == target_qkey)
}

// WR opcodes: 0=RDMA_WRITE, 1=RDMA_WRITE_WITH_IMM, 2=SEND, 3=SEND_WITH_IMM, 4=RDMA_READ.
pub open spec fn roce_opcode_allowed(qp_type: nat, wr_op: nat) -> bool {
    (qp_type == IB_QPT_RC as nat && wr_op <= IB_WR_RDMA_READ as nat)
        || (qp_type == IB_QPT_UC as nat && wr_op < IB_WR_RDMA_READ as nat)
        || (qp_type == IB_QPT_UD as nat && (wr_op == 2 || wr_op == 3))
}

pub open spec fn dmabuf_range_valid(
    offset: nat,
    length: nat,
    dmabuf_size: nat,
    max_len: nat,
) -> bool {
    length > 0 && length <= max_len && offset + length <= dmabuf_size
}

pub proof fn proof_peer_rejects_unknown_transport(
    st: nat,
    sq: nat,
    tt: nat,
    ts: nat,
    tq: nat,
)
    requires
        !is_supported_qp_type(st),
    ensures
        !validate_loopback_peer_spec(st, sq, tt, ts, tq),
{
}

pub proof fn proof_peer_requires_matching_transport(
    st: nat,
    sq: nat,
    tt: nat,
    ts: nat,
    tq: nat,
)
    requires
        st != tt,
    ensures
        !validate_loopback_peer_spec(st, sq, tt, ts, tq),
{
}

pub proof fn proof_peer_rejects_reset_and_err(
    st: nat,
    sq: nat,
    tt: nat,
    ts: nat,
    tq: nat,
)
    requires
        ts == 0 || ts >= 6,
    ensures
        !validate_loopback_peer_spec(st, sq, tt, ts, tq),
{
}

pub proof fn proof_ud_peer_requires_matching_qkey(
    sq: nat,
    ts: nat,
    tq: nat,
)
    requires
        sq != tq,
    ensures
        !validate_loopback_peer_spec(4, sq, 4, ts, tq),
{
}

pub proof fn proof_rc_uc_ignore_qkey(
    st: nat,
    sq: nat,
    ts: nat,
    tq: nat,
)
    requires
        st == 2 || st == 3,
        state_allows_recv(ts),
    ensures
        validate_loopback_peer_spec(st, sq, st, ts, tq),
{
}

pub proof fn proof_uc_forbids_rdma_read()
    ensures
        !roce_opcode_allowed(3, 4),
{
}

pub proof fn proof_uc_allows_send_and_write(wr_op: nat)
    requires
        wr_op <= 3,
    ensures
        roce_opcode_allowed(3, wr_op),
{
}

pub proof fn proof_ud_allows_only_send_variants(wr_op: nat)
    ensures
        roce_opcode_allowed(4, wr_op) <==> (wr_op == 2 || wr_op == 3),
{
}

pub proof fn proof_ud_forbids_rdma_ops()
    ensures
        !roce_opcode_allowed(4, 0),
        !roce_opcode_allowed(4, 1),
        !roce_opcode_allowed(4, 4),
{
}

pub proof fn proof_unknown_qp_type_forbids_all_ops(qp_type: nat, wr_op: nat)
    requires
        !is_supported_qp_type(qp_type),
    ensures
        !roce_opcode_allowed(qp_type, wr_op),
{
}

pub proof fn proof_dmabuf_range_nonzero_and_in_bounds(
    offset: nat,
    length: nat,
    dmabuf_size: nat,
    max_len: nat,
)
    requires
        dmabuf_range_valid(offset, length, dmabuf_size, max_len),
    ensures
        length >= 1,
        offset <= dmabuf_size,
        offset + length <= dmabuf_size,
        length <= max_len,
{
}

pub proof fn proof_w70d_non_vacuous_witnesses()
    ensures
        validate_loopback_peer_spec(3, 0, 3, 3, 99),
        validate_loopback_peer_spec(4, 0x11223344, 4, 3, 0x11223344),
        !validate_loopback_peer_spec(4, 0x11223344, 4, 3, 0x99990000),
        !validate_loopback_peer_spec(3, 0, 4, 3, 0),
        !validate_loopback_peer_spec(3, 0, 3, 0, 0),
        roce_opcode_allowed(3, 1),
        !roce_opcode_allowed(3, 4),
        roce_opcode_allowed(4, 3),
        !roce_opcode_allowed(4, 0),
        dmabuf_range_valid(4080, 32, 8192, 65536),
        !dmabuf_range_valid(8192, 1, 8192, 65536),
{
}

} // verus!

fn main() {}
