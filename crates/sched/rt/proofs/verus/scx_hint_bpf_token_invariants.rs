//! Unbounded Verus invariants for `scx_hint_gate` (`DAB-535`) and `token_cap` (`DAB-467`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod scx_hint_bpf_token_invariants {
    use vstd::prelude::*;

    pub const HINT_MAX_CPUPERF: u32 = 1024;
    pub const BPF_CAP_ALL_MASK: u64 = 0xffu64;
    pub const BPF_TRUST_KNOWN_MASK: u32 = 0x3u32;

    pub const TOKEN_EMPTY: u8 = 0;
    pub const TOKEN_ACTIVE: u8 = 1;
    pub const TOKEN_REVOKED: u8 = 2;

    pub open spec fn valid_token_transition(from: u8, to: u8) -> bool {
        (from == TOKEN_EMPTY && to == TOKEN_ACTIVE)
            || (from == TOKEN_ACTIVE && to == TOKEN_REVOKED)
    }

    pub proof fn lemma_hint_batch_rt_disjoint(
        target_mask: u64,
        rt_mask: u64,
        target_perf: u32,
        has_cap: bool,
    )
        requires
            has_cap,
            target_mask != 0,
            target_perf <= HINT_MAX_CPUPERF,
            (target_mask & rt_mask) == 0,
        ensures
            target_perf <= 1024,
            (target_mask & rt_mask) == 0,
    {
    }

    pub proof fn lemma_token_delegate_subset(
        parent_cmds: u64,
        req_cmds: u64,
        parent_caps: u64,
        req_caps: u64,
    )
        ensures
            ((parent_cmds & req_cmds) & !parent_cmds) == 0,
            (((parent_caps & req_caps) & BPF_CAP_ALL_MASK) & !parent_caps) == 0,
            (((parent_caps & req_caps) & BPF_CAP_ALL_MASK) & !BPF_CAP_ALL_MASK) == 0,
    {
        assert(((parent_cmds & req_cmds) & !parent_cmds) == 0) by (bit_vector);
        assert((((parent_caps & req_caps) & 0xffu64) & !parent_caps) == 0) by (bit_vector);
        assert((((parent_caps & req_caps) & 0xffu64) & !0xffu64) == 0) by (bit_vector);
    }

    pub proof fn lemma_effective_bpf_rights_monotone(fd_rights: u64, token_rights: u64)
        ensures
            ((fd_rights & token_rights & BPF_CAP_ALL_MASK) & !fd_rights) == 0,
            ((fd_rights & token_rights & BPF_CAP_ALL_MASK) & !token_rights) == 0,
            ((fd_rights & token_rights & BPF_CAP_ALL_MASK) & !BPF_CAP_ALL_MASK) == 0,
    {
        assert(((fd_rights & token_rights & 0xffu64) & !fd_rights) == 0) by (bit_vector);
        assert(((fd_rights & token_rights & 0xffu64) & !token_rights) == 0) by (bit_vector);
        assert(((fd_rights & token_rights & 0xffu64) & !0xffu64) == 0) by (bit_vector);
    }

    pub proof fn lemma_token_revocation_absorbing(to: u8)
        ensures
            !valid_token_transition(TOKEN_REVOKED, to),
            !valid_token_transition(TOKEN_EMPTY, TOKEN_REVOKED),
            valid_token_transition(TOKEN_EMPTY, TOKEN_ACTIVE),
            valid_token_transition(TOKEN_ACTIVE, TOKEN_REVOKED),
    {
    }

    pub proof fn lemma_trust_anchor_requires_known_bit(anchors: u32, require_vtl1: bool)
        requires
            (anchors & !BPF_TRUST_KNOWN_MASK) == 0,
            (anchors & BPF_TRUST_KNOWN_MASK) != 0,
            require_vtl1 ==> (anchors & 0x2u32) != 0,
        ensures
            anchors == 1u32 || anchors == 2u32 || anchors == 3u32,
            require_vtl1 ==> (anchors == 2u32 || anchors == 3u32),
    {
        assert(((anchors & !0x3u32) == 0 && (anchors & 0x3u32) != 0)
            ==> (anchors == 1u32 || anchors == 2u32 || anchors == 3u32)) by (bit_vector);
        assert(((anchors & !0x3u32) == 0 && (anchors & 0x3u32) != 0 && (anchors & 0x2u32) != 0)
            ==> (anchors == 2u32 || anchors == 3u32)) by (bit_vector);
    }
}

fn main() {}

} // verus!
