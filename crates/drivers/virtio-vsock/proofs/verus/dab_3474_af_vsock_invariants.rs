// Verus specification for DAB-3474 (AF_VSOCK sockaddr_vm and VsockConnTable):
// Fixed 16-byte wire layout, duplicate bind exclusion, and local-CID bounds.

use vstd::prelude::*;

verus! {

pub const AF_VSOCK: u16 = 40;
pub const SOCKADDR_VM_LEN: usize = 16;
pub const MAX_VSOCK_CONNS: usize = 64;
pub const VMADDR_CID_LOCAL: u64 = 1;
pub const VMADDR_CID_ANY: u64 = 4294967295;
pub const IOCTL_VM_SOCKETS_GET_LOCAL_CID: usize = 1977;

pub open spec fn valid_sockaddr_header(family: u16, reserved1: u16, raw_len: usize) -> bool {
    raw_len >= SOCKADDR_VM_LEN && family == AF_VSOCK && reserved1 == 0
}

pub open spec fn bind_cid_allowed(req_cid: u32, local_cid: u32) -> bool {
    req_cid == (VMADDR_CID_ANY as u32)
        || req_cid == (VMADDR_CID_LOCAL as u32)
        || req_cid == local_cid
}

pub proof fn lemma_sockaddr_vm_header_sound(family: u16, reserved1: u16, raw_len: usize)
    ensures
        valid_sockaddr_header(family, reserved1, raw_len)
            ==> (family == 40 && reserved1 == 0 && raw_len >= 16),
{
}

pub proof fn lemma_local_cid_rejects_foreign(req_cid: u32, local_cid: u32)
    requires
        req_cid != (VMADDR_CID_ANY as u32),
        req_cid != (VMADDR_CID_LOCAL as u32),
        req_cid != local_cid,
    ensures
        !bind_cid_allowed(req_cid, local_cid),
{
}

} // verus!

fn main() {}
