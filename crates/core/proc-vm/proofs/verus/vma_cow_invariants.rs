use vstd::prelude::*;

verus! {

pub spec const PAGE_SIZE: nat = 4096;
pub spec const USER_VA_LIMIT: nat = 0x7FFF_FFFF_F000;

pub struct SpecVma {
    pub start: nat,
    pub end: nat,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

pub open spec fn spec_vma_valid(v: SpecVma) -> bool {
    v.start < v.end
        && v.end <= USER_VA_LIMIT
        && v.start % PAGE_SIZE == 0
        && v.end % PAGE_SIZE == 0
        && !(v.write && v.execute)
}

pub open spec fn spec_vmas_sorted_disjoint(vmas: Seq<SpecVma>) -> bool {
    (forall|i: int| 0 <= i < vmas.len() ==> spec_vma_valid(vmas[i]))
        && (forall|i: int, j: int| 0 <= i < j < vmas.len() ==> vmas[i].end <= vmas[j].start)
}

pub proof fn lemma_vma_bounds_and_wx(vmas: Seq<SpecVma>, i: int)
    requires
        spec_vmas_sorted_disjoint(vmas),
        0 <= i < vmas.len(),
    ensures
        vmas[i].start < vmas[i].end,
        vmas[i].end <= USER_VA_LIMIT,
        !(vmas[i].write && vmas[i].execute),
{
}

/// Splitting `vmas[idx]` at page-aligned `split_va` (`start < split_va < end`)
/// preserves `spec_vmas_sorted_disjoint`.
pub proof fn lemma_split_preserves_sorted_disjoint(
    vmas: Seq<SpecVma>,
    idx: int,
    split_va: nat,
)
    requires
        spec_vmas_sorted_disjoint(vmas),
        0 <= idx < vmas.len(),
        vmas[idx].start < split_va,
        split_va < vmas[idx].end,
        split_va % PAGE_SIZE == 0,
    ensures
        ({
            let v = vmas[idx];
            let left = SpecVma { start: v.start, end: split_va, ..v };
            let right = SpecVma { start: split_va, end: v.end, ..v };
            let out = vmas.subrange(0, idx).push(left).push(right)
                + vmas.subrange(idx + 1, vmas.len() as int);
            spec_vmas_sorted_disjoint(out)
        }),
{
    let v = vmas[idx];
    let left = SpecVma { start: v.start, end: split_va, ..v };
    let right = SpecVma { start: split_va, end: v.end, ..v };
    let prefix = vmas.subrange(0, idx);
    let suffix = vmas.subrange(idx + 1, vmas.len() as int);
    let out = prefix.push(left).push(right) + suffix;

    assert(spec_vma_valid(left));
    assert(spec_vma_valid(right));
    assert forall|i: int| 0 <= i < out.len() implies spec_vma_valid(out[i]) by {
        if i < idx {
            assert(out[i] == vmas[i]);
        } else if i == idx {
            assert(out[i] == left);
        } else if i == idx + 1 {
            assert(out[i] == right);
        } else {
            assert(out[i] == vmas[i - 1]);
        }
    };
    assert forall|i: int, j: int| 0 <= i < j < out.len() implies out[i].end <= out[j].start by {
        if j < idx {
            assert(out[i] == vmas[i] && out[j] == vmas[j]);
        } else if i < idx && j == idx {
            assert(out[i] == vmas[i] && out[j] == left);
            assert(vmas[i].end <= vmas[idx].start);
        } else if i < idx && j == idx + 1 {
            assert(out[i] == vmas[i] && out[j] == right);
            assert(vmas[i].end <= vmas[idx].start);
        } else if i == idx && j == idx + 1 {
            assert(out[i] == left && out[j] == right);
        } else if i < idx && j > idx + 1 {
            assert(out[i] == vmas[i] && out[j] == vmas[j - 1]);
        } else if (i == idx || i == idx + 1) && j > idx + 1 {
            assert(out[j] == vmas[j - 1]);
            assert(vmas[idx].end <= vmas[j - 1].start);
        } else {
            assert(out[i] == vmas[i - 1] && out[j] == vmas[j - 1]);
        }
    };
}

/// Removing `vmas[idx]` (`munmap` of a whole VMA) preserves `spec_vmas_sorted_disjoint`.
pub proof fn lemma_munmap_preserves_sorted_disjoint(vmas: Seq<SpecVma>, idx: int)
    requires
        spec_vmas_sorted_disjoint(vmas),
        0 <= idx < vmas.len(),
    ensures
        spec_vmas_sorted_disjoint(vmas.remove(idx)),
{
    let out = vmas.remove(idx);
    assert forall|i: int| 0 <= i < out.len() implies spec_vma_valid(out[i]) by {
        if i < idx {
            assert(out[i] == vmas[i]);
        } else {
            assert(out[i] == vmas[i + 1]);
        }
    };
    assert forall|i: int, j: int| 0 <= i < j < out.len() implies out[i].end <= out[j].start by {
        if j < idx {
            assert(out[i] == vmas[i] && out[j] == vmas[j]);
        } else if i < idx && j >= idx {
            assert(out[i] == vmas[i] && out[j] == vmas[j + 1]);
        } else {
            assert(out[i] == vmas[i + 1] && out[j] == vmas[j + 1]);
        }
    };
}

/// Updating `vmas[idx]` permissions (`mprotect`) with W^X-safe `(r, w, x)`
/// preserves `spec_vmas_sorted_disjoint`.
pub proof fn lemma_mprotect_preserves_sorted_disjoint(
    vmas: Seq<SpecVma>,
    idx: int,
    read: bool,
    write: bool,
    execute: bool,
)
    requires
        spec_vmas_sorted_disjoint(vmas),
        0 <= idx < vmas.len(),
        !(write && execute),
    ensures
        ({
            let v = vmas[idx];
            let updated = SpecVma { read, write, execute, ..v };
            spec_vmas_sorted_disjoint(vmas.update(idx, updated))
        }),
{
}

pub struct SpecCowStep {
    pub old_frame_refcount: nat,
    pub new_frame_refcount: nat,
    pub copied: bool,
}

pub open spec fn spec_cow_write_fault(old_refcount: nat) -> SpecCowStep {
    if old_refcount <= 1 {
        SpecCowStep {
            old_frame_refcount: old_refcount,
            new_frame_refcount: 0,
            copied: false,
        }
    } else {
        SpecCowStep {
            old_frame_refcount: (old_refcount - 1) as nat,
            new_frame_refcount: 1,
            copied: true,
        }
    }
}

/// CoW write fault conserves total physical-frame references:
/// `old_frame_refcount + new_frame_refcount == old_refcount` and when `copied`,
/// the new private frame has `refcount == 1`.
pub proof fn lemma_cow_fault_refcount_conserved(old_refcount: nat)
    requires
        old_refcount >= 1,
    ensures
        ({
            let step = spec_cow_write_fault(old_refcount);
            step.old_frame_refcount + step.new_frame_refcount == old_refcount
                && (old_refcount == 1 ==> (!step.copied && step.old_frame_refcount == 1))
                && (old_refcount > 1 ==> (step.copied && step.new_frame_refcount == 1 && step.old_frame_refcount >= 1))
        }),
{
}

} // verus!
