use vstd::prelude::*;

verus! {

// ============================================================================
// Unbounded SMT invariants for elysian-hvci-gmet-proofs (DAB-289, DAB-282)
// ============================================================================

pub open spec fn spec_protected_from_vtl0(owner: int) -> bool {
    owner == 1 || owner == 2 || owner == 5
}

pub open spec fn spec_wx_safe(write: bool, exec_s: bool, exec_u: bool) -> bool {
    !(write && (exec_s || exec_u))
}

pub open spec fn spec_gmet_mode_sep(exec_s: bool, exec_u: bool) -> bool {
    !(exec_s && exec_u)
}

pub open spec fn spec_vtl0_map_allowed(
    owner: int,
    write: bool,
    exec_s: bool,
    exec_u: bool,
    wx_sealed: bool,
) -> bool {
    owner >= 0 && owner <= 5
        && !spec_protected_from_vtl0(owner)
        && owner != 0
        && (!(owner == 4) || !(exec_s || exec_u))
        && (!wx_sealed || spec_wx_safe(write, exec_s, exec_u))
}

pub proof fn proof_vtl0_never_maps_private_or_wiping(
    write: bool,
    exec_s: bool,
    exec_u: bool,
    wx_sealed: bool,
)
    ensures
        !spec_vtl0_map_allowed(1, write, exec_s, exec_u, wx_sealed),
        !spec_vtl0_map_allowed(2, write, exec_s, exec_u, wx_sealed),
        !spec_vtl0_map_allowed(5, write, exec_s, exec_u, wx_sealed),
{
}

pub proof fn proof_wx_seal_blocks_rwx(
    owner: int,
    exec_s: bool,
    exec_u: bool,
)
    requires
        exec_s || exec_u,
    ensures
        !spec_vtl0_map_allowed(owner, true, exec_s, exec_u, true),
{
}

pub proof fn proof_bounce_never_executable(
    write: bool,
    exec_s: bool,
    exec_u: bool,
    wx_sealed: bool,
)
    requires
        exec_s || exec_u,
    ensures
        !spec_vtl0_map_allowed(4, write, exec_s, exec_u, wx_sealed),
{
}

pub proof fn proof_gmet_exec_exclusive(
    write: bool,
    exec_s: bool,
    exec_u: bool,
)
    requires
        spec_wx_safe(write, exec_s, exec_u),
        spec_gmet_mode_sep(exec_s, exec_u),
    ensures
        !(exec_s && exec_u),
        !(write && exec_s),
        !(write && exec_u),
{
}

pub proof fn proof_non_vacuous_witnesses()
    ensures
        spec_vtl0_map_allowed(3, true, false, false, true),
        spec_vtl0_map_allowed(3, false, true, false, true),
        !spec_vtl0_map_allowed(3, true, true, false, true),
        spec_gmet_mode_sep(true, false),
        spec_gmet_mode_sep(false, true),
        !spec_gmet_mode_sep(true, true),
{
}

fn main() {}

} // verus!
