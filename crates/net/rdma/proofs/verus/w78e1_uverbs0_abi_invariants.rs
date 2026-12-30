// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus SMT proofs for Track 78E-1 (`DAB-375`, `DAB-1213`):
//! - `/dev/infiniband/uverbs0` ioctl output attribute length validation
//! - Non-truncating port-number validation
//! - `dma-buf` empty/all-ones poison size rejection
//! - `NETLINK_RDMA` reply queue bound (`MAX_NL_REPLIES`)
//!
//! Zero verifier escapes.

use vstd::prelude::*;

verus! {

pub const MAX_NL_REPLIES: usize = 64;

pub open spec fn nl_queue_has_room_spec(cur_len: nat, incoming: nat) -> bool {
    cur_len + incoming <= MAX_NL_REPLIES as nat
}

pub open spec fn ioctl_out_attr_len_ok(attr_len: nat, required: nat) -> bool {
    attr_len >= required
}

pub open spec fn ioctl_port_num_ok(raw_port: nat, phys_port_cnt: nat) -> bool {
    1 <= raw_port && raw_port <= 255 && raw_port <= phys_port_cnt
}

pub open spec fn dmabuf_size_ok(size: u64) -> bool {
    size != 0 && size != u64::MAX
}

pub proof fn proof_nl_queue_bounded_on_accept(cur_len: nat, incoming: nat)
    requires
        nl_queue_has_room_spec(cur_len, incoming),
    ensures
        cur_len + incoming <= MAX_NL_REPLIES as nat,
        cur_len <= MAX_NL_REPLIES as nat,
{
}

pub proof fn proof_nl_queue_rejects_overflow(cur_len: nat, incoming: nat)
    requires
        cur_len + incoming > MAX_NL_REPLIES as nat,
    ensures
        !nl_queue_has_room_spec(cur_len, incoming),
{
}

pub proof fn proof_nl_queue_full_rejects_positive(incoming: nat)
    requires
        incoming >= 1,
    ensures
        !nl_queue_has_room_spec(MAX_NL_REPLIES as nat, incoming),
{
}

pub proof fn proof_ioctl_attr_len_prevents_overwrite(attr_len: nat, required: nat)
    requires
        ioctl_out_attr_len_ok(attr_len, required),
    ensures
        required <= attr_len,
{
}

pub proof fn proof_ioctl_attr_len_rejects_short(attr_len: nat, required: nat)
    requires
        attr_len < required,
    ensures
        !ioctl_out_attr_len_ok(attr_len, required),
{
}

pub proof fn proof_ioctl_port_rejects_zero(phys_port_cnt: nat)
    ensures
        !ioctl_port_num_ok(0, phys_port_cnt),
{
}

pub proof fn proof_ioctl_port_rejects_high_bits(raw_port: nat, phys_port_cnt: nat)
    requires
        raw_port >= 256,
    ensures
        !ioctl_port_num_ok(raw_port, phys_port_cnt),
{
}

pub proof fn proof_ioctl_port_rejects_oob(raw_port: nat, phys_port_cnt: nat)
    requires
        raw_port > phys_port_cnt,
    ensures
        !ioctl_port_num_ok(raw_port, phys_port_cnt),
{
}

pub proof fn proof_dmabuf_rejects_zero_and_poison()
    ensures
        !dmabuf_size_ok(0),
        !dmabuf_size_ok(u64::MAX),
{
}

pub proof fn proof_dmabuf_accepts_interior(size: u64)
    requires
        size >= 1,
        size < u64::MAX,
    ensures
        dmabuf_size_ok(size),
{
}

pub proof fn proof_w78e1_non_vacuous_witnesses()
    ensures
        nl_queue_has_room_spec(0, 2),
        nl_queue_has_room_spec(62, 2),
        !nl_queue_has_room_spec(63, 2),
        ioctl_out_attr_len_ok(4, 4),
        !ioctl_out_attr_len_ok(3, 4),
        ioctl_port_num_ok(1, 1),
        !ioctl_port_num_ok(257, 1),
        dmabuf_size_ok(4096),
        !dmabuf_size_ok(0),
        !dmabuf_size_ok(u64::MAX),
{
}

pub proof fn proof_response_copy_prefix_bounded(encoded_len: nat, core_out: nat)
    ensures
        ({
            let copy = if encoded_len < core_out { encoded_len } else { core_out };
            let zero = if core_out > copy { (core_out - copy) as nat } else { 0 };
            copy + zero == core_out && copy <= encoded_len
        }),
{
}

} // verus!

fn main() {}
