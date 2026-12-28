// Standalone Verus invariants for DAB-3427 (M45.30): cgroup BPF attach flags/bounds
// and monotonic cgroup v2 controller delegation.
use vstd::prelude::*;

verus! {

pub const MAX_CGROUP_ATTACHES: usize = 256;
pub const BPF_F_ALLOW_OVERRIDE: u32 = 1;
pub const BPF_F_ALLOW_MULTI: u32 = 2;
pub const BPF_F_REPLACE: u32 = 4;
pub const BPF_CGROUP_ATTACH_FLAGS_MASK: u32 = 7;

pub open spec fn spec_attach_flags_ok(flags: u32) -> bool {
    ((flags & !BPF_CGROUP_ATTACH_FLAGS_MASK) == 0u32)
        && !(((flags & BPF_F_ALLOW_OVERRIDE) != 0u32) && ((flags & BPF_F_ALLOW_MULTI) != 0u32))
}

pub fn check_attach_flags(flags: u32) -> (ok: bool)
    ensures
        ok <==> spec_attach_flags_ok(flags),
{
    if (flags & !BPF_CGROUP_ATTACH_FLAGS_MASK) != 0u32 {
        return false;
    }
    if (flags & BPF_F_ALLOW_OVERRIDE) != 0u32 && (flags & BPF_F_ALLOW_MULTI) != 0u32 {
        return false;
    }
    true
}

pub open spec fn spec_delegation_ok(parent_mask: u32, child_mask: u32) -> bool {
    (child_mask & !parent_mask) == 0u32
}

pub fn check_delegation(parent_mask: u32, child_mask: u32) -> (ok: bool)
    ensures
        ok <==> spec_delegation_ok(parent_mask, child_mask),
{
    (child_mask & !parent_mask) == 0u32
}

pub fn check_attach_capacity(cur_len: usize) -> (ok: bool)
    ensures
        ok <==> cur_len < MAX_CGROUP_ATTACHES,
{
    cur_len < MAX_CGROUP_ATTACHES
}

pub fn smoke_checks() {
    let f_ok = check_attach_flags(6u32);
    assert(spec_attach_flags_ok(6u32)) by (bit_vector);
    assert(f_ok);
    let f_bad_combo = check_attach_flags(3u32);
    assert(!spec_attach_flags_ok(3u32)) by (bit_vector);
    assert(!f_bad_combo);
    let f_bad_bit = check_attach_flags(16u32);
    assert(!spec_attach_flags_ok(16u32)) by (bit_vector);
    assert(!f_bad_bit);
    let d_ok = check_delegation(0b1111u32, 0b0101u32);
    assert(spec_delegation_ok(0b1111u32, 0b0101u32)) by (bit_vector);
    assert(d_ok);
    let d_bad = check_delegation(0b0011u32, 0b0100u32);
    assert(!spec_delegation_ok(0b0011u32, 0b0100u32)) by (bit_vector);
    assert(!d_bad);
    let cap_bad = check_attach_capacity(MAX_CGROUP_ATTACHES);
    assert(!cap_bad);
}

} // verus!

fn main() {}
