//! Verus formal invariants for Proprietary Driver Containment (`DAB-383`):
//! AMD-Vi IOMMU quarantine, TCB taint monotonicity, `PhiLia093` module
//! admission, and TCB boundary enforcement.

use vstd::prelude::*;

verus! {

pub const MODULE_SIG_VERSION: u16 = 1;
pub const MODULE_SIG_HEADER_LEN: usize = 66;
pub const MAX_MODULE_SIG_LEN: usize = 4096;
pub const MAX_PROTECTED_RANGES: usize = 64;
pub const MAX_DOMAIN_MAPPINGS: usize = 256;

/// Half-open overlap test matching `PhysRange::overlaps`.
pub open spec fn spec_ranges_overlap(s1: nat, e1: nat, s2: nat, e2: nat) -> bool {
    s1 < e2 && s2 < e1
}

pub proof fn lemma_disjoint_mapping_never_overlaps_protected(
    pa_s: nat,
    pa_e: nat,
    prot_s: nat,
    prot_e: nat,
)
    requires
        pa_s < pa_e,
        prot_s < prot_e,
        !spec_ranges_overlap(pa_s, pa_e, prot_s, prot_e),
    ensures
        pa_e <= prot_s || prot_e <= pa_s,
{
}

/// Lifecycle states matching `QuarantineState`.
/// 0 = Unbound, 1 = Quarantined, 2 = Isolated, 3 = Faulted, 4 = Revoking, 5 = Revoked.
pub open spec fn spec_can_map(state: nat) -> bool {
    state == 1 || state == 2
}

pub open spec fn spec_pages_reclaimable(state: nat, revoke_epoch: nat, acked_epoch: nat) -> bool {
    state == 5 && acked_epoch >= revoke_epoch
}

pub proof fn lemma_fault_state_forbids_mapping_and_reclaim(
    revoke_epoch: nat,
    acked_epoch: nat,
)
    ensures
        !spec_can_map(3),
        !spec_pages_reclaimable(3, revoke_epoch, acked_epoch),
{
}

pub proof fn lemma_revoke_requires_fence_ack(revoke_epoch: nat, acked_epoch: nat)
    requires
        acked_epoch < revoke_epoch,
    ensures
        !spec_pages_reclaimable(4, revoke_epoch, acked_epoch),
        !spec_pages_reclaimable(5, revoke_epoch, acked_epoch),
{
}

pub proof fn lemma_taint_monotonic(cur: u64, added: u64)
    ensures
        (cur & (cur | added)) == cur,
        (added & (cur | added)) == added,
{
    assert((cur & (cur | added)) == cur) by (bit_vector);
    assert((added & (cur | added)) == added) by (bit_vector);
}

/// Module admission predicate mirroring `evaluate_module_admission`.
/// lockdown: 0 = Off, 1 = Integrity, 2 = Confidentiality
/// key_status: 0 = TrustedCore, 1 = TrustedFirstParty, 2 = TrustedThirdParty, 3 = Revoked, 4 = Unknown
/// Returns tier (0..=4) where 4 = Rejected.
pub open spec fn spec_admit_module(
    lockdown: nat,
    secure_boot: bool,
    sig_present: bool,
    sig_valid: bool,
    digest_ok: bool,
    key_status: nat,
    svn: nat,
    min_svn: nat,
    proprietary: bool,
) -> nat {
    let trusted_key = key_status <= 2;
    let strict = secure_boot || lockdown != 0;
    if sig_present && (key_status == 3 || !sig_valid || !digest_ok || svn < min_svn) {
        4 // Rejected
    } else if (!sig_present || !trusted_key) && strict {
        4 // Rejected
    } else if proprietary {
        if lockdown == 2 {
            4 // Rejected
        } else {
            3 // QuarantinedProprietary
        }
    } else if !sig_present || !trusted_key {
        3 // QuarantinedProprietary
    } else {
        key_status
    }
}

pub proof fn lemma_admission_fail_closed(
    lockdown: nat,
    secure_boot: bool,
    sig_present: bool,
    sig_valid: bool,
    digest_ok: bool,
    key_status: nat,
    svn: nat,
    min_svn: nat,
    proprietary: bool,
)
    ensures
        sig_present && key_status == 3 ==> spec_admit_module(lockdown, secure_boot, sig_present, sig_valid, digest_ok, key_status, svn, min_svn, proprietary) == 4,
        sig_present && !sig_valid ==> spec_admit_module(lockdown, secure_boot, sig_present, sig_valid, digest_ok, key_status, svn, min_svn, proprietary) == 4,
        sig_present && !digest_ok ==> spec_admit_module(lockdown, secure_boot, sig_present, sig_valid, digest_ok, key_status, svn, min_svn, proprietary) == 4,
        sig_present && svn < min_svn ==> spec_admit_module(lockdown, secure_boot, sig_present, sig_valid, digest_ok, key_status, svn, min_svn, proprietary) == 4,
        (secure_boot || lockdown != 0) && !sig_present ==> spec_admit_module(lockdown, secure_boot, sig_present, sig_valid, digest_ok, key_status, svn, min_svn, proprietary) == 4,
        proprietary ==> spec_admit_module(lockdown, secure_boot, sig_present, sig_valid, digest_ok, key_status, svn, min_svn, proprietary) >= 3,
        proprietary && lockdown == 2 ==> spec_admit_module(lockdown, secure_boot, sig_present, sig_valid, digest_ok, key_status, svn, min_svn, proprietary) == 4,
{
}

/// Capability check matching `TcbBoundaryGuard::check_capability`.
/// tier: 0=CoreSigned, 1=FirstPartySigned, 2=ThirdPartySigned, 3=QuarantinedProprietary, 4=Rejected
/// cap: 0..=5 privileged, 6=SafeDmaRequest, 7=MmioBarAccess
pub open spec fn spec_cap_allowed(tier: nat, cap: nat) -> bool {
    let privileged = cap < 6;
    if tier <= 1 {
        true
    } else if tier == 2 {
        cap != 4 && cap != 5
    } else if tier == 3 {
        !privileged
    } else {
        false
    }
}

pub proof fn lemma_quarantined_denied_all_privileged_caps(cap: nat)
    requires
        cap < 6,
    ensures
        !spec_cap_allowed(3, cap),
        !spec_cap_allowed(4, cap),
{
}

} // verus!
