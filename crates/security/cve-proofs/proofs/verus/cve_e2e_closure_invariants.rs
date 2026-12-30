use vstd::prelude::*;

verus! {

// ============================================================================
// Unbounded SMT invariants for elysian-cve-e2e-harness (DAB-632)
// ============================================================================

pub open spec fn spec_status_rank(status: int) -> int {
    status
}

pub open spec fn spec_requires_test_id(status: int) -> bool {
    status == 2 || status == 3
}

pub open spec fn spec_is_high_or_critical(severity: int) -> bool {
    severity == 2 || severity == 3
}

pub open spec fn spec_ratchet_allows(
    base_status: int,
    cand_status: int,
    severity: int,
    test_id: int,
    strict: bool,
) -> bool {
    0 <= base_status && base_status <= 3
        && 0 <= cand_status && cand_status <= 3
        && 0 <= severity && severity <= 3
        && cand_status >= base_status
        && (!spec_requires_test_id(cand_status) || test_id > 0)
        && (!strict || !spec_is_high_or_critical(severity) || cand_status != 0)
}

pub proof fn proof_ratchet_monotonic_and_transitive(
    s0: int,
    s1: int,
    s2: int,
    severity: int,
    t1: int,
    t2: int,
    strict: bool,
)
    requires
        spec_ratchet_allows(s0, s1, severity, t1, strict),
        spec_ratchet_allows(s1, s2, severity, t2, strict),
    ensures
        spec_ratchet_allows(s0, s2, severity, t2, strict),
        s2 >= s0,
{
}

pub proof fn proof_ratchet_blocks_critical_open_when_strict(
    base_status: int,
    test_id: int,
)
    ensures
        !spec_ratchet_allows(base_status, 0, 3, test_id, true),
{
}

pub proof fn proof_ratchet_requires_test_id_for_mitigated_and_verified(
    base_status: int,
    severity: int,
    strict: bool,
)
    ensures
        !spec_ratchet_allows(base_status, 2, severity, 0, strict),
        !spec_ratchet_allows(base_status, 3, severity, 0, strict),
{
}

pub proof fn proof_summary_conservation(
    open: int,
    not_applicable: int,
    mitigated: int,
    verified: int,
    open_hc: int,
)
    requires
        open >= 0,
        not_applicable >= 0,
        mitigated >= 0,
        verified >= 0,
        0 <= open_hc && open_hc <= open,
    ensures
        open + not_applicable + mitigated + verified >= 0,
        open_hc <= open + not_applicable + mitigated + verified,
{
}

pub open spec fn spec_valid_hid_keycode(k: int) -> bool {
    k == 0 || (k > 3 && k <= 0xE7)
}

pub open spec fn spec_valid_mouse_buttons(mask: int) -> bool {
    0 <= mask && mask <= 0x1F
}

pub open spec fn spec_valid_rel_delta(d: int) -> bool {
    -127 <= d && d <= 127
}

pub proof fn proof_hid_release_all_always_valid()
    ensures
        spec_valid_hid_keycode(0),
        spec_valid_mouse_buttons(0),
        spec_valid_rel_delta(0),
{
}

pub proof fn proof_hid_rejects_reserved_keys_and_min_delta()
    ensures
        !spec_valid_hid_keycode(1),
        !spec_valid_hid_keycode(3),
        !spec_valid_hid_keycode(0xE8),
        !spec_valid_mouse_buttons(0x20),
        !spec_valid_rel_delta(-128),
{
}

pub proof fn proof_non_vacuous_witnesses()
    ensures
        spec_ratchet_allows(0, 2, 3, 42, true),
        spec_ratchet_allows(2, 3, 3, 42, true),
        !spec_ratchet_allows(3, 2, 3, 42, false),
{
}

fn main() {}

} // verus!
