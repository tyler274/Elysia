// Track 69C (DAB-288): Unbounded formal invariants for Universal Fat Mach-O
// non-overlap, LC_DYLD_CHAINED_FIXUPS layout and chain termination, lock-free
// generation-tagged Mach port capability state, and Metal-to-Vulkan bounds.
use vstd::prelude::*;

verus! {

pub spec const MAX_FAT_ALIGN_EXP: nat = 30;
pub spec const DYLD_CHAINED_FIXUPS_HEADER_SIZE: nat = 28;
pub spec const MAX_CHAINED_IMPORTS: nat = 65_536;
pub spec const MAX_METAL_BINDINGS: nat = 32;
pub spec const MAX_METAL_THREADS_PER_GROUP: nat = 1024;
pub spec const PORT_GEN_MAX: nat = 65_535;
pub spec const PORT_REF_MAX: nat = 65_535;

pub open spec fn ranges_disjoint(a_off: nat, a_len: nat, b_off: nat, b_len: nat) -> bool {
    a_off + a_len <= b_off || b_off + b_len <= a_off
}

pub open spec fn ranges_overlap(a_off: nat, a_len: nat, b_off: nat, b_len: nat) -> bool {
    a_off < b_off + b_len && b_off < a_off + a_len
}

pub proof fn lemma_fat_overlap_complement_of_disjoint(
    a_off: nat,
    a_len: nat,
    b_off: nat,
    b_len: nat,
)
    ensures
        ranges_overlap(a_off, a_len, b_off, b_len) == !ranges_disjoint(a_off, a_len, b_off, b_len),
{
}

pub proof fn lemma_fat_overlap_symmetric(a_off: nat, a_len: nat, b_off: nat, b_len: nat)
    ensures
        ranges_overlap(a_off, a_len, b_off, b_len) == ranges_overlap(b_off, b_len, a_off, a_len),
{
}

pub proof fn lemma_fat_touching_slices_disjoint(a_off: nat, a_len: nat, b_len: nat)
    ensures
        !ranges_overlap(a_off, a_len, a_off + a_len, b_len),
{
}

pub proof fn lemma_fat_slice_bounds_within_file(
    data_len: nat,
    table_end: nat,
    slice_off: nat,
    slice_size: nat,
)
    requires
        slice_size > 0,
        slice_off >= table_end,
        slice_off + slice_size <= data_len,
    ensures
        table_end < data_len,
        slice_off < data_len,
{
}

pub proof fn lemma_chained_fixups_layout_ordered_and_disjoint(
    blob_len: nat,
    starts_off: nat,
    imports_off: nat,
    imports_count: nat,
    entry_size: nat,
    symbols_off: nat,
)
    requires
        starts_off >= DYLD_CHAINED_FIXUPS_HEADER_SIZE,
        imports_off >= starts_off,
        imports_count <= MAX_CHAINED_IMPORTS,
        entry_size == 4 || entry_size == 8 || entry_size == 16,
        imports_off + imports_count * entry_size <= symbols_off,
        symbols_off <= blob_len,
    ensures
        ranges_disjoint(
            0,
            DYLD_CHAINED_FIXUPS_HEADER_SIZE,
            starts_off,
            (imports_off - starts_off) as nat,
        ),
        ranges_disjoint(
            imports_off,
            imports_count * entry_size,
            symbols_off,
            (blob_len - symbols_off) as nat,
        ),
        imports_off + imports_count * entry_size <= blob_len,
{
}

pub proof fn lemma_chained_fixups_step_strictly_increases(
    off: nat,
    next_units: nat,
    stride: nat,
)
    requires
        next_units > 0,
        stride == 4 || stride == 8,
    ensures
        off + next_units * stride > off,
{
    assert(next_units * stride >= 4) by (nonlinear_arith)
        requires
            next_units > 0,
            stride == 4 || stride == 8,
    ;
}

pub proof fn lemma_bind_ordinal_in_bounds(ordinal: nat, imports_count: nat)
    requires
        ordinal < imports_count,
        imports_count <= MAX_CHAINED_IMPORTS,
    ensures
        ordinal < MAX_CHAINED_IMPORTS,
{
}

pub open spec fn pack_port_word(
    gen: nat,
    send: nat,
    send_once: nat,
    live: nat,
    recv: nat,
    revoked: nat,
) -> nat {
    gen
        + send * 65_536
        + send_once * 4_294_967_296
        + live * 281_474_976_710_656
        + recv * 562_949_953_421_312
        + revoked * 1_125_899_906_842_624
}

pub proof fn lemma_port_word_fields_disjoint(
    g1: nat, s1: nat, o1: nat, l1: nat, r1: nat, v1: nat,
    g2: nat, s2: nat, o2: nat, l2: nat, r2: nat, v2: nat,
)
    requires
        g1 <= PORT_GEN_MAX && g2 <= PORT_GEN_MAX,
        s1 <= PORT_REF_MAX && s2 <= PORT_REF_MAX,
        o1 <= PORT_REF_MAX && o2 <= PORT_REF_MAX,
        l1 <= 1 && l2 <= 1,
        r1 <= 1 && r2 <= 1,
        v1 <= 1 && v2 <= 1,
        pack_port_word(g1, s1, o1, l1, r1, v1) == pack_port_word(g2, s2, o2, l2, r2, v2),
    ensures
        g1 == g2 && s1 == s2 && o1 == o2 && l1 == l2 && r1 == r2 && v1 == v2,
{
}

pub proof fn lemma_port_generation_monotonic_and_aba_free(old_gen: nat, next_gen: nat)
    requires
        old_gen < PORT_GEN_MAX,
        next_gen == old_gen + 1,
    ensures
        next_gen > old_gen,
        next_gen != old_gen,
        next_gen <= PORT_GEN_MAX,
{
}

pub proof fn lemma_port_move_send_conserves_rights(src_send: nat, dst_send: nat)
    requires
        src_send > 0,
        dst_send < PORT_REF_MAX,
    ensures
        ((src_send - 1) as nat) + (dst_send + 1) == src_send + dst_send,
        dst_send + 1 <= PORT_REF_MAX,
{
}

pub proof fn lemma_port_move_rollback_restores_rights(dst_send: nat)
    requires
        dst_send < PORT_REF_MAX,
    ensures
        (((dst_send + 1) - 1) as nat) == dst_send,
{
}

pub proof fn lemma_port_revoked_blocks_transfers(revoked: bool, allow_transfer: bool)
    requires
        !allow_transfer || !revoked,
        revoked,
    ensures
        !allow_transfer,
{
}

pub proof fn lemma_metal_render_bindings_bounded(vs: nat, fs: nat)
    requires
        vs + fs <= MAX_METAL_BINDINGS,
    ensures
        vs <= MAX_METAL_BINDINGS,
        fs <= MAX_METAL_BINDINGS,
{
}

pub proof fn lemma_metal_compute_threads_positive_and_bounded(x: nat, y: nat, z: nat)
    requires
        x > 0 && y > 0 && z > 0,
        (x * y) * z <= MAX_METAL_THREADS_PER_GROUP,
    ensures
        (x * y) * z >= 1,
        (x * y) * z <= MAX_METAL_THREADS_PER_GROUP,
{
    assert(x * y >= 1) by (nonlinear_arith)
        requires
            x > 0,
            y > 0,
    ;
    assert((x * y) * z >= 1) by (nonlinear_arith)
        requires
            x * y >= 1,
            z > 0,
    ;
}

pub proof fn lemma_metal_blit_copy_in_bounds(
    src_off: nat,
    dst_off: nat,
    size: nat,
    src_len: nat,
    dst_len: nat,
)
    requires
        size > 0,
        src_off + size <= src_len,
        dst_off + size <= dst_len,
    ensures
        src_off < src_len,
        dst_off < dst_len,
{
}

} // verus!

fn main() {}
