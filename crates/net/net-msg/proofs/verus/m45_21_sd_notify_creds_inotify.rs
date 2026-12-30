// Verus standalone proof for M45.21 (`DAB-3398`):
// `SO_PASSCRED`/`SCM_CREDENTIALS` sender verification (zero unprivileged spoofing),
// bounded `SCM_RIGHTS` capacity, and overflow-safe `CMSG_ALIGN`.
//
// Target crates:
// - `crates/net/net-msg/src/lib.rs`
// - `crates/net/net-unix/src/lib.rs`

use vstd::prelude::*;

verus! {

pub const SCM_RIGHTS: i32 = 1;
pub const SCM_CREDENTIALS: i32 = 2;
pub const UCRED_SIZE: u64 = 12;
pub const MAX_SCM_RIGHTS: u64 = 253;
pub const CMSGHDR_SIZE: u64 = 16;

pub struct CredModel {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub open spec fn cred_eq(a: CredModel, b: CredModel) -> bool {
    a.pid == b.pid && a.uid == b.uid && a.gid == b.gid
}

pub open spec fn spec_verify_ucred(
    actual: CredModel,
    has_req: bool,
    req: CredModel,
    has_cap_sys_admin: bool,
) -> (bool, CredModel) {
    if !has_req {
        (true, actual)
    } else if cred_eq(actual, req) {
        (true, actual)
    } else if has_cap_sys_admin {
        (true, req)
    } else {
        (false, actual)
    }
}

pub proof fn lemma_unprivileged_cannot_spoof_ucred(actual: CredModel, req: CredModel)
    requires
        !cred_eq(actual, req),
    ensures
        !spec_verify_ucred(actual, true, req, false).0,
{
}

pub proof fn lemma_absent_or_matching_ucred_keeps_actual(
    actual: CredModel,
    has_req: bool,
    req: CredModel,
    has_cap: bool,
)
    requires
        !has_req || cred_eq(actual, req),
    ensures
        spec_verify_ucred(actual, has_req, req, has_cap).0,
        cred_eq(spec_verify_ucred(actual, has_req, req, has_cap).1, actual),
{
}

pub proof fn lemma_cmsg_align_preserves_bound(len: u64)
    requires
        len <= 4096u64,
    ensures
        (add(len, 7u64) & !7u64) >= len,
        (add(len, 7u64) & !7u64) <= add(len, 7u64),
{
    assert((len <= 4096u64) ==> ((add(len, 7u64) & !7u64) >= len && (add(len, 7u64) & !7u64) <= add(len, 7u64))) by (bit_vector);
}

pub proof fn lemma_scm_rights_count_bounded(count: u64)
    requires
        count <= MAX_SCM_RIGHTS,
    ensures
        CMSGHDR_SIZE + count * 4u64 <= 1028u64,
{
}

pub fn exec_verify_allowed(same: bool, has_cap_sys_admin: bool) -> (ok: bool)
    ensures
        ok == (same || has_cap_sys_admin),
{
    same || has_cap_sys_admin
}

pub fn main() {}

} // verus!
