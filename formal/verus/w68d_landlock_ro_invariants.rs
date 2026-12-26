//! Verus formal invariants for Wave 68 Track 68D (`DAB-172`):
//! - Read-only Landlock grants (`EXECUTE | READ_FILE | READ_DIR`) are strictly
//!   disjoint from all mutating FS rights (`WRITE_FILE`, `REMOVE_*`, `MAKE_*`,
//!   `REFER`, `TRUNCATE`, `IOCTL_DEV`, `RESOLVE_UNIX`).
//! - `open_flags_access` always requires `WRITE_FILE` on `O_TRUNC`/`O_APPEND`
//!   and `MAKE_REG` on `O_CREAT` for regular files.
//! - Stacked Landlock layers can never restore a denied mutating right.

use vstd::prelude::*;

verus! {

pub const READ_ONLY_FS_RIGHTS: u64 = 13; // (1<<0) | (1<<2) | (1<<3)
pub const MUTATING_FS_RIGHTS: u64 = 131058; // ((1<<17) - 1) & !13
pub const O_CREAT_FLAG: u32 = 64;
pub const O_TRUNC_FLAG: u32 = 512;
pub const O_APPEND_FLAG: u32 = 1024;
pub const WRITE_FILE: u64 = 2;
pub const MAKE_REG: u64 = 256;

pub open spec fn spec_is_read_only_grant(mask: u64) -> bool {
    mask != 0 && (mask & !READ_ONLY_FS_RIGHTS) == 0
}

pub open spec fn spec_open_flags_access_file(flags: u32) -> u64 {
    let mode = flags & 3u32;
    let base: u64 = if mode == 0u32 {
        4u64
    } else if mode == 1u32 {
        2u64
    } else {
        6u64
    };
    let with_trunc: u64 = if (flags & (O_TRUNC_FLAG | O_APPEND_FLAG)) != 0u32 {
        base | WRITE_FILE
    } else {
        base
    };
    if (flags & O_CREAT_FLAG) != 0u32 {
        with_trunc | MAKE_REG
    } else {
        with_trunc
    }
}

pub proof fn lemma_ro_and_mutating_disjoint()
    ensures
        (READ_ONLY_FS_RIGHTS & MUTATING_FS_RIGHTS) == 0u64,
        (READ_ONLY_FS_RIGHTS | MUTATING_FS_RIGHTS) == 131071u64,
{
    assert((13u64 & 131058u64) == 0u64) by (bit_vector);
    assert((13u64 | 131058u64) == 131071u64) by (bit_vector);
}

pub proof fn lemma_ro_grant_excludes_mutating(mask: u64)
    ensures
        spec_is_read_only_grant(mask) ==> (mask & MUTATING_FS_RIGHTS) == 0u64,
        spec_is_read_only_grant(mask) ==> (mask & WRITE_FILE) == 0u64,
        spec_is_read_only_grant(mask) ==> (mask & MAKE_REG) == 0u64,
{
    assert(
        (mask != 0u64 && (mask & !13u64) == 0u64)
            ==> ((mask & 131058u64) == 0u64 && (mask & 2u64) == 0u64 && (mask & 256u64) == 0u64)
    ) by (bit_vector);
}

pub proof fn lemma_open_flags_never_ro_on_mutation(flags: u32)
    ensures
        (flags & (O_TRUNC_FLAG | O_APPEND_FLAG)) != 0u32
            ==> (spec_open_flags_access_file(flags) & WRITE_FILE) != 0u64,
        (flags & O_CREAT_FLAG) != 0u32
            ==> (spec_open_flags_access_file(flags) & MAKE_REG) != 0u64,
        (flags & (O_TRUNC_FLAG | O_APPEND_FLAG | O_CREAT_FLAG)) != 0u32
            ==> !spec_is_read_only_grant(spec_open_flags_access_file(flags)),
{
    let base: u64 = if (flags & 3u32) == 0u32 {
        4u64
    } else if (flags & 3u32) == 1u32 {
        2u64
    } else {
        6u64
    };
    let with_trunc: u64 = if (flags & 1536u32) != 0u32 {
        base | 2u64
    } else {
        base
    };
    let req: u64 = if (flags & 64u32) != 0u32 {
        with_trunc | 256u64
    } else {
        with_trunc
    };
    assert((O_TRUNC_FLAG | O_APPEND_FLAG) == 1536u32) by (bit_vector);
    assert((O_TRUNC_FLAG | O_APPEND_FLAG | O_CREAT_FLAG) == 1600u32) by (bit_vector);
    assert(req == spec_open_flags_access_file(flags));
    assert(((flags & 1536u32) != 0u32) ==> ((req & 2u64) != 0u64)) by (bit_vector)
        requires
            with_trunc == (if (flags & 1536u32) != 0u32 { base | 2u64 } else { base }),
            req == (if (flags & 64u32) != 0u32 { with_trunc | 256u64 } else { with_trunc }),
    ;
    assert(((flags & 64u32) != 0u32) ==> ((req & 256u64) != 0u64)) by (bit_vector)
        requires
            req == (if (flags & 64u32) != 0u32 { with_trunc | 256u64 } else { with_trunc }),
    ;
    assert(((flags & 1600u32) != 0u32) ==> !((req != 0u64) && ((req & !13u64) == 0u64))) by (bit_vector)
        requires
            with_trunc == (if (flags & 1536u32) != 0u32 { base | 2u64 } else { base }),
            req == (if (flags & 64u32) != 0u32 { with_trunc | 256u64 } else { with_trunc }),
    ;
}

pub proof fn lemma_stacking_monotone_denies_write(
    layer1_denied: u64,
    layer2_denied: u64,
    req: u64,
)
    ensures
        ((req & layer1_denied) != 0u64) ==> ((req & (layer1_denied | layer2_denied)) != 0u64),
{
    assert(((req & layer1_denied) != 0u64) ==> ((req & (layer1_denied | layer2_denied)) != 0u64))
        by (bit_vector);
}

fn main() {}

} // verus!
