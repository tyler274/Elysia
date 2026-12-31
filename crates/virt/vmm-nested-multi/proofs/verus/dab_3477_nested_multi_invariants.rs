// Verus specification for DAB-3477 (`vmm-nested-multi`):
// Enforces the multi-arch nested virtualization depth ceiling (`L0 -> L1 -> L2`)
// and host-mediated `hv_sock` / `AF_VSOCK` CID isolation rules.

use vstd::prelude::*;

verus! {

pub const MAX_NESTED_DEPTH: u8 = 2;
pub const VMADDR_CID_HOST: u32 = 2;
pub const VMADDR_CID_ANY: u32 = 4294967295;
pub const MIN_GUEST_VSOCK_CID: u32 = 3;

pub open spec fn depth_allowed(depth: u8) -> bool {
    depth <= MAX_NESTED_DEPTH
}

pub open spec fn can_enter_l2(depth: u8, in_l2: bool) -> bool {
    !in_l2 && depth < MAX_NESTED_DEPTH
}

pub open spec fn hvsock_route_allowed(
    bound_guest_cid: u32,
    src_cid: u32,
    dst_cid: u32,
    from_guest: bool,
) -> bool {
    bound_guest_cid >= MIN_GUEST_VSOCK_CID
        && bound_guest_cid != VMADDR_CID_ANY
        && if from_guest {
            src_cid == bound_guest_cid && dst_cid == VMADDR_CID_HOST
        } else {
            src_cid == VMADDR_CID_HOST && dst_cid == bound_guest_cid
        }
}

pub proof fn lemma_enter_l2_preserves_depth_cap(depth: u8, in_l2: bool)
    requires
        can_enter_l2(depth, in_l2),
    ensures
        depth_allowed((depth + 1) as u8),
{
}

pub proof fn lemma_hvsock_rejects_guest_to_guest(
    bound_guest_cid: u32,
    src_cid: u32,
    dst_cid: u32,
)
    requires
        dst_cid != VMADDR_CID_HOST,
    ensures
        !hvsock_route_allowed(bound_guest_cid, src_cid, dst_cid, true),
{
}

pub proof fn lemma_hvsock_rejects_host_spoof(
    bound_guest_cid: u32,
    dst_cid: u32,
)
    requires
        bound_guest_cid >= MIN_GUEST_VSOCK_CID,
    ensures
        !hvsock_route_allowed(bound_guest_cid, VMADDR_CID_HOST, dst_cid, true),
{
}

} // verus!

fn main() {}
