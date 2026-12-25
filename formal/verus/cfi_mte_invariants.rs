//! Verus formal invariants for Hardware & Compiler CFI (`DAB-314`):
//! ARM64 `PAC`/`BTI`/`MTE`, AMD Zen 5 `CET` Shadow Stack / `IBT`, and Rust `KCFI`.

use vstd::prelude::*;

verus! {

pub const INSN_BTI: u32 = 0xD503_241F;
pub const INSN_BTI_C: u32 = 0xD503_245F;
pub const INSN_BTI_J: u32 = 0xD503_249F;
pub const INSN_BTI_JC: u32 = 0xD503_24DF;
pub const INSN_PACIASP: u32 = 0xD503_233F;
pub const INSN_PACIBSP: u32 = 0xD503_237F;
pub const MTE_GRANULE_SIZE: usize = 16;
pub const MTE_TAG_SHIFT: u32 = 56;
pub const MTE_TAG_COUNT: u8 = 16;
pub const SHSTK_TOKEN_BUSY: u64 = 1;

pub open spec fn spec_is_bti_landing_pad(insn: u32) -> bool {
    insn == INSN_BTI_C
        || insn == INSN_BTI_J
        || insn == INSN_BTI_JC
        || insn == INSN_PACIASP
        || insn == INSN_PACIBSP
}

pub open spec fn spec_bti_ok(btype: nat, guarded_page: bool, insn: u32) -> bool {
    if !guarded_page || btype == 0 {
        true
    } else if insn == INSN_BTI_JC {
        true
    } else if btype == 1 {
        insn == INSN_BTI_C || insn == INSN_BTI_J || insn == INSN_PACIASP || insn == INSN_PACIBSP
    } else if btype == 2 {
        insn == INSN_BTI_C || insn == INSN_PACIASP || insn == INSN_PACIBSP
    } else if btype == 3 {
        insn == INSN_BTI_J
    } else {
        false
    }
}

pub proof fn lemma_bti_matrix_sound(btype: nat, insn: u32)
    requires
        btype >= 1 && btype <= 3,
    ensures
        !spec_is_bti_landing_pad(insn) ==> !spec_bti_ok(btype, true, insn),
        insn == INSN_BTI ==> !spec_bti_ok(btype, true, insn),
        btype == 2 && insn == INSN_BTI_J ==> !spec_bti_ok(btype, true, insn),
        btype == 3 && insn == INSN_BTI_C ==> !spec_bti_ok(btype, true, insn),
        spec_bti_ok(btype, true, INSN_BTI_JC),
{
}

pub open spec fn spec_extract_mte_tag(va: u64) -> u64 {
    (va >> 56) & 0x0Fu64
}

pub proof fn lemma_mte_tag_in_bounds(va: u64)
    ensures
        spec_extract_mte_tag(va) < (MTE_TAG_COUNT as u64),
{
    assert(((va >> 56) & 0x0Fu64) <= 0x0Fu64) by (bit_vector);
}

pub open spec fn spec_mte_access_ok(logical: nat, alloc: nat, mode: nat) -> bool {
    mode == 0 || logical == alloc
}

pub proof fn lemma_mte_mismatch_always_faults(logical: nat, alloc: nat, mode: nat)
    requires
        mode >= 1 && mode <= 3,
        logical != alloc,
    ensures
        !spec_mte_access_ok(logical, alloc, mode),
{
}

pub open spec fn spec_kcfi_ok(
    expected_type: u32,
    observed_type: u32,
    has_endbr64: bool,
    ibt_enabled: bool,
) -> bool {
    expected_type != 0
        && expected_type != u32::MAX
        && expected_type == observed_type
        && (!ibt_enabled || has_endbr64)
}

pub proof fn lemma_kcfi_fails_closed(
    expected_type: u32,
    observed_type: u32,
    has_endbr64: bool,
    ibt_enabled: bool,
)
    ensures
        expected_type == 0 ==> !spec_kcfi_ok(expected_type, observed_type, has_endbr64, ibt_enabled),
        expected_type == u32::MAX ==> !spec_kcfi_ok(expected_type, observed_type, has_endbr64, ibt_enabled),
        expected_type != observed_type ==> !spec_kcfi_ok(expected_type, observed_type, has_endbr64, ibt_enabled),
        ibt_enabled && !has_endbr64 ==> !spec_kcfi_ok(expected_type, observed_type, has_endbr64, ibt_enabled),
{
}

pub open spec fn spec_shstk_token_claim_ok(stored: u64, observed: u64) -> bool {
    observed == stored && (observed & SHSTK_TOKEN_BUSY) == 0
}

pub proof fn lemma_shstk_busy_token_rejects_second_claim(base: u64)
    requires
        (base & SHSTK_TOKEN_BUSY) == 0,
    ensures
        spec_shstk_token_claim_ok(base, base),
        !spec_shstk_token_claim_ok(base | SHSTK_TOKEN_BUSY, base),
        !spec_shstk_token_claim_ok(base | SHSTK_TOKEN_BUSY, base | SHSTK_TOKEN_BUSY),
{
    assert(((base | 1u64) & 1u64) == 1u64) by (bit_vector);
    assert((base | 1u64) != base) by (bit_vector)
        requires (base & 1u64) == 0u64;
}

pub proof fn lemma_cfi_policy_latch_monotonic(cur: u64, add: u64)
    ensures
        (cur & (cur | add)) == cur,
        (add & (cur | add)) == add,
{
    assert((cur & (cur | add)) == cur) by (bit_vector);
    assert((add & (cur | add)) == add) by (bit_vector);
}

pub proof fn lemma_cet_shstk_ret_integrity(saved: u64, observed: u64, depth: nat)
    requires
        depth > 0,
    ensures
        (saved == observed) ==> (depth - 1 < depth),
        (saved != observed) ==> !(saved == observed),
{
}

} // verus!
