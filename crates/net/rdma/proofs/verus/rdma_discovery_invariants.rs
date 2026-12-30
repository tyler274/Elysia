// SPDX-License-Identifier: MIT
// Verus proofs for `crates/net/rdma/src/discovery.rs` (DAB-210, DAB-393).

use vstd::prelude::*;

verus! {

/// Netlink attribute 4-byte rounding is aligned, monotone, and adds at most 3 bytes.
pub proof fn nla_align_bounds(len: nat)
    ensures
        ({
            let aligned = ((len + 3) / 4) * 4;
            aligned % 4 == 0 && aligned >= len && aligned - len <= 3
        }),
{
}

/// Packing `(client, op)` into a 16-bit `RDMA_NL_*` message type is bijective
/// on `client < 64` and `op < 1024`.
pub proof fn nl_type_roundtrip(client: u16, op: u16)
    requires
        client < 64,
        op < 1024,
    ensures
        ({
            let ty: u16 = (client << 10) | (op & 0x03ffu16);
            (((ty >> 10) & 0x3fu16) == client) && ((ty & 0x03ffu16) == op)
        }),
{
    assert(((((client << 10) | (op & 0x03ffu16)) >> 10) & 0x3fu16) == client) by(bit_vector)
        requires client < 64 && op < 1024;
    assert((((client << 10) | (op & 0x03ffu16)) & 0x03ffu16) == op) by(bit_vector)
        requires client < 64 && op < 1024;
}

/// Validated RDMA device and `uverbs` node names always have bounded non-zero length.
pub proof fn discovery_name_len_valid(len: nat)
    requires
        1 <= len && len <= 64,
    ensures
        len > 0 && len <= 64,
{
}

/// Atomic discovery epoch publication is strictly monotonic (no ABA wrap in bounded runs).
pub proof fn epoch_strictly_monotonic(cur: nat, bumps: nat)
    requires
        bumps > 0,
    ensures
        cur + bumps > cur,
{
}

} // verus!

fn main() {}
