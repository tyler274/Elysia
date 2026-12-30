//! Verus formal invariants for Wave 54 Track 54D (`DAB-802` + `DAB-584`):
//! - ML-DSA-65 signed eBPF envelope verification + `BpfAuthTokenGate` revocation.
//! - Cross-certificate digest/length binding between `GeoCostCertificate` and
//!   `PccCertificate`, plus static complexity pre-check gating `verifier::verify`.

use vstd::prelude::*;

verus! {

pub const PQ_BPF_HEADER_LEN: usize = 52;
pub const PQ_BPF_SIG_MSG_LEN: usize = 64;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const TOKEN_EMPTY: u8 = 0;
pub const TOKEN_ACTIVE: u8 = 1;
pub const TOKEN_REVOKED: u8 = 2;

/// Models `verify_pq_envelope_signature` + `authorize_signed_bpf_load_verified`.
pub open spec fn spec_mldsa_load_ok(
    envelope_valid: bool,
    epoch_ok: bool,
    digest_matches: bool,
    sig_verified: bool,
    trust_anchor_ok: bool,
    token_state: u8,
    scope_ok: bool,
    cap_ok: bool,
) -> bool {
    envelope_valid
        && epoch_ok
        && digest_matches
        && sig_verified
        && trust_anchor_ok
        && token_state == TOKEN_ACTIVE
        && scope_ok
        && cap_ok
}

pub proof fn lemma_mldsa_load_fails_closed(
    envelope_valid: bool,
    epoch_ok: bool,
    digest_matches: bool,
    sig_verified: bool,
    trust_anchor_ok: bool,
    token_state: u8,
    scope_ok: bool,
    cap_ok: bool,
)
    ensures
        !envelope_valid ==> !spec_mldsa_load_ok(envelope_valid, epoch_ok, digest_matches, sig_verified, trust_anchor_ok, token_state, scope_ok, cap_ok),
        !epoch_ok ==> !spec_mldsa_load_ok(envelope_valid, epoch_ok, digest_matches, sig_verified, trust_anchor_ok, token_state, scope_ok, cap_ok),
        !digest_matches ==> !spec_mldsa_load_ok(envelope_valid, epoch_ok, digest_matches, sig_verified, trust_anchor_ok, token_state, scope_ok, cap_ok),
        !sig_verified ==> !spec_mldsa_load_ok(envelope_valid, epoch_ok, digest_matches, sig_verified, trust_anchor_ok, token_state, scope_ok, cap_ok),
        !trust_anchor_ok ==> !spec_mldsa_load_ok(envelope_valid, epoch_ok, digest_matches, sig_verified, trust_anchor_ok, token_state, scope_ok, cap_ok),
        token_state != TOKEN_ACTIVE ==> !spec_mldsa_load_ok(envelope_valid, epoch_ok, digest_matches, sig_verified, trust_anchor_ok, token_state, scope_ok, cap_ok),
        token_state == TOKEN_REVOKED ==> !spec_mldsa_load_ok(envelope_valid, epoch_ok, digest_matches, sig_verified, trust_anchor_ok, token_state, scope_ok, cap_ok),
{
}

/// Models `DenyAllMlDsaVerifier`: `sig_verified == false` always rejects.
pub proof fn lemma_deny_all_verifier_always_rejects(
    envelope_valid: bool,
    epoch_ok: bool,
    digest_matches: bool,
    trust_anchor_ok: bool,
    token_state: u8,
    scope_ok: bool,
    cap_ok: bool,
)
    ensures
        !spec_mldsa_load_ok(
            envelope_valid,
            epoch_ok,
            digest_matches,
            false,
            trust_anchor_ok,
            token_state,
            scope_ok,
            cap_ok,
        ),
{
}

/// Models `cross_cert_binding_ok` + `verify_pcc_with_geo_cost`.
pub open spec fn spec_pcc_geo_ok(
    geo_ok: bool,
    pcc_ok: bool,
    geo_len: nat,
    pcc_len: nat,
    digest_eq: bool,
    pcc_insns: nat,
    geo_certified_insns: nat,
) -> bool {
    geo_ok
        && pcc_ok
        && geo_len == pcc_len
        && digest_eq
        && pcc_insns <= geo_certified_insns
}

pub proof fn lemma_cross_cert_binding_prevents_splice(
    geo_ok: bool,
    pcc_ok: bool,
    geo_len: nat,
    pcc_len: nat,
    digest_eq: bool,
    pcc_insns: nat,
    geo_certified_insns: nat,
)
    ensures
        !digest_eq ==> !spec_pcc_geo_ok(geo_ok, pcc_ok, geo_len, pcc_len, digest_eq, pcc_insns, geo_certified_insns),
        geo_len != pcc_len ==> !spec_pcc_geo_ok(geo_ok, pcc_ok, geo_len, pcc_len, digest_eq, pcc_insns, geo_certified_insns),
        pcc_insns > geo_certified_insns ==> !spec_pcc_geo_ok(geo_ok, pcc_ok, geo_len, pcc_len, digest_eq, pcc_insns, geo_certified_insns),
        !geo_ok ==> !spec_pcc_geo_ok(geo_ok, pcc_ok, geo_len, pcc_len, digest_eq, pcc_insns, geo_certified_insns),
        !pcc_ok ==> !spec_pcc_geo_ok(geo_ok, pcc_ok, geo_len, pcc_len, digest_eq, pcc_insns, geo_certified_insns),
{
}

/// Models `precheck_and_verify`: complexity precheck gates verifier admission.
pub open spec fn spec_precheck_and_verify(precheck_ok: bool, verifier_ok: bool) -> bool {
    precheck_ok && verifier_ok
}

pub proof fn lemma_precheck_gates_verifier(verifier_ok: bool)
    ensures
        !spec_precheck_and_verify(false, verifier_ok),
{
}

} // verus!
