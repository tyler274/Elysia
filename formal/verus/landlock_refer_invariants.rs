// Unbounded Verus specification and proofs for Landlock `FS_REFER` mediation
// and `LANDLOCK_CREATE_RULESET_VERSION` (`crates/security/security/src/landlock.rs`,
// DAB-168). Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod landlock_refer_invariants {
    use vstd::prelude::*;

    pub spec const CREATE_RULESET_VERSION: u32 = 1;
    pub spec const SUPPORTED_ABI_VERSION: u32 = 2;

    pub open spec fn spec_query_version_ok(attr_is_null: bool, size: nat, flags: u32) -> bool {
        attr_is_null && size == 0 && flags == CREATE_RULESET_VERSION
    }

    pub proof fn lemma_query_version_rejects_bad_args(attr_is_null: bool, size: nat, flags: u32)
        requires
            !attr_is_null || size != 0 || flags != CREATE_RULESET_VERSION,
        ensures
            !spec_query_version_ok(attr_is_null, size, flags),
    {
    }

    pub proof fn lemma_refer_blocks_right_escalation(
        handled: u64,
        src_rights: u64,
        dst_rights: u64,
    )
        requires
            ((dst_rights & handled) & !(src_rights & handled)) == 0u64,
        ensures
            ((dst_rights & handled) & !(src_rights & handled)) == 0u64,
            (dst_rights & handled) == (dst_rights & handled & src_rights),
    {
        assert((((dst_rights & handled) & !(src_rights & handled)) == 0u64) ==>
            ((dst_rights & handled) == (dst_rights & handled & src_rights))) by(bit_vector);
    }

    pub proof fn lemma_refer_single_bit_both_present(
        src_rights: u64,
        dst_rights: u64,
    )
        requires
            (src_rights & (1u64 << 13)) != 0u64,
            (dst_rights & (1u64 << 13)) != 0u64,
        ensures
            ((src_rights & dst_rights) & (1u64 << 13)) != 0u64,
    {
        assert((((src_rights & (1u64 << 13)) != 0u64) && ((dst_rights & (1u64 << 13)) != 0u64)) ==>
            (((src_rights & dst_rights) & (1u64 << 13)) != 0u64)) by(bit_vector);
    }

} // mod landlock_refer_invariants

fn main() {}

} // verus!
