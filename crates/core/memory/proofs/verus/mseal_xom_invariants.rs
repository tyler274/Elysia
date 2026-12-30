use vstd::prelude::*;

verus! {

// ============================================================================
// Unbounded SMT invariants for mseal(2) / mimmutable (DAB-401) and XOM (DAB-307)
// ============================================================================

pub const SEAL_MSEAL: u8 = 1;
pub const SEAL_IMMUTABLE: u8 = 2;
pub const SEAL_TEXT_WX: u8 = 4;
pub const SEAL_ALL_MASK: u8 = 7;

pub const PKEY_COUNT: usize = 16;
pub const PKRU_XOM_BITS: u32 = 3;

pub open spec fn spec_is_sealed(seal_bits: u8) -> bool {
    (seal_bits & 3u8) != 0
}

pub open spec fn spec_mutation_allowed(
    seal_bits: u8,
    is_madvise_discard: bool,
    is_private_anon_ro: bool,
) -> bool {
    (seal_bits & !7u8) == 0
        && (if !spec_is_sealed(seal_bits) {
            true
        } else if is_madvise_discard {
            ((seal_bits & 2u8) == 0) && !is_private_anon_ro
        } else {
            false
        })
}

pub proof fn proof_seal_latch_monotonic(old_bits: u8, add_bits: u8)
    requires
        (old_bits & !SEAL_ALL_MASK) == 0,
        (add_bits & !SEAL_ALL_MASK) == 0,
    ensures
        ((old_bits | add_bits) & !SEAL_ALL_MASK) == 0,
        spec_is_sealed(old_bits) ==> spec_is_sealed(old_bits | add_bits),
{
    assert(((old_bits | add_bits) & !SEAL_ALL_MASK) == 0) by (bit_vector)
        requires (old_bits & !SEAL_ALL_MASK) == 0, (add_bits & !SEAL_ALL_MASK) == 0;
    assert(((old_bits & 3u8) != 0) ==> (((old_bits | add_bits) & 3u8) != 0)) by (bit_vector);
}

pub proof fn proof_sealed_blocks_structural_mutations(
    seal_bits: u8,
    is_private_anon_ro: bool,
)
    requires
        spec_is_sealed(seal_bits),
    ensures
        !spec_mutation_allowed(seal_bits, false, is_private_anon_ro),
{
}

pub proof fn proof_immutable_blocks_discard(is_private_anon_ro: bool)
    ensures
        !spec_mutation_allowed(2u8, true, is_private_anon_ro),
        !spec_mutation_allowed(3u8, true, is_private_anon_ro),
{
    assert((2u8 & 3u8) != 0 && (2u8 & 2u8) != 0) by (bit_vector);
    assert((3u8 & 3u8) != 0 && (3u8 & 2u8) != 0) by (bit_vector);
}

pub open spec fn spec_valid_alloc_pkey(key: int) -> bool {
    1 <= key && key < (PKEY_COUNT as int)
}

pub open spec fn spec_pkru_xom(pkru: u32, key: u32) -> bool {
    1 <= key && key < 16 && (((pkru >> (key * 2)) & PKRU_XOM_BITS) == PKRU_XOM_BITS)
}

pub proof fn proof_pkru_xom_sets_ad_wd_and_preserves_key0(pkru: u32, key: u32)
    requires
        1 <= key && key < 16,
    ensures
        spec_pkru_xom(pkru | (PKRU_XOM_BITS << (key * 2)), key),
        ((pkru | (PKRU_XOM_BITS << (key * 2))) & 3) == (pkru & 3),
{
    let shift: u32 = (key * 2) as u32;
    assert(shift >= 2 && shift <= 30);
    assert((((pkru | (3u32 << shift)) >> shift) & 3u32) == 3u32) by (bit_vector)
        requires shift >= 2 && shift <= 30;
    assert(((pkru | (3u32 << shift)) & 3u32) == (pkru & 3u32)) by (bit_vector)
        requires shift >= 2 && shift <= 30;
}

pub open spec fn spec_aarch64_xom_valid(read: bool, write: bool, exec: bool) -> bool {
    !(write && exec)
}

pub open spec fn spec_aarch64_is_el0_xom(read: bool, write: bool, exec: bool) -> bool {
    exec && !read && !write
}

pub proof fn proof_xom_never_writable(read: bool, write: bool, exec: bool)
    requires
        spec_aarch64_xom_valid(read, write, exec),
        spec_aarch64_is_el0_xom(read, write, exec),
    ensures
        !write,
        !read,
        exec,
{
}

pub proof fn proof_non_vacuous_witnesses()
    ensures
        spec_mutation_allowed(0u8, false, true),
        spec_mutation_allowed(1u8, true, false),
        !spec_mutation_allowed(1u8, true, true),
        spec_valid_alloc_pkey(1),
        !spec_valid_alloc_pkey(0),
        !spec_valid_alloc_pkey(16),
        spec_aarch64_is_el0_xom(false, false, true),
        !spec_aarch64_xom_valid(false, true, true),
{
    assert((0u8 & !7u8) == 0 && (0u8 & 3u8) == 0) by (bit_vector);
    assert((1u8 & !7u8) == 0 && (1u8 & 3u8) != 0 && (1u8 & 2u8) == 0) by (bit_vector);
}

fn main() {}

} // verus!
