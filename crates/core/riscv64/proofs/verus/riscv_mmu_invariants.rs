use vstd::prelude::*;

verus! {

pub spec const PTE_V: u64 = 1u64;
pub spec const PTE_R: u64 = 2u64;
pub spec const PTE_W: u64 = 4u64;
pub spec const PTE_X: u64 = 8u64;

/// RISC-V Privileged Spec v1.12 PTE permission & W^X safety.
pub open spec fn spec_pte_perms_valid(raw: u64) -> bool {
    let v = (raw & PTE_V) != 0u64;
    let r = (raw & PTE_R) != 0u64;
    let w = (raw & PTE_W) != 0u64;
    let x = (raw & PTE_X) != 0u64;
    v && !(!r && w) && !(w && x)
}

pub proof fn lemma_pte_rejects_reserved_rw_and_wx(raw: u64)
    ensures
        spec_pte_perms_valid(raw) ==> (raw & PTE_V) != 0u64,
        spec_pte_perms_valid(raw) ==> !((raw & PTE_R) == 0u64 && (raw & PTE_W) != 0u64),
        spec_pte_perms_valid(raw) ==> !((raw & PTE_W) != 0u64 && (raw & PTE_X) != 0u64),
{
}

/// Hugepage alignment invariant: `ppn % (2^(9*level)) == 0` implies physical address
/// `ppn * 4096` is aligned to `4096 * 2^(9*level)`.
pub open spec fn spec_hugepage_aligned(ppn: nat, align_pages: nat) -> bool {
    align_pages > 0 && ppn % align_pages == 0
}

pub proof fn lemma_hugepage_pa_aligned(ppn: nat, align_pages: nat)
    requires
        spec_hugepage_aligned(ppn, align_pages),
    ensures
        (ppn * 4096) % (align_pages * 4096) == 0,
{
    let q = ppn / align_pages;
    assert(ppn == q * align_pages) by (nonlinear_arith)
        requires
            align_pages > 0,
            ppn % align_pages == 0,
            q == ppn / align_pages,
    ;
    assert(ppn * 4096 == q * (align_pages * 4096)) by (nonlinear_arith)
        requires
            ppn == q * align_pages,
    ;
    vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q as int, (align_pages * 4096) as int);
}

/// Canonical VA invariant for Sv39/Sv48/Sv57:
/// low-half `[0, 2^(bits-1))` and high-half `[2^64 - 2^(bits-1), 2^64)` are disjoint.
pub open spec fn spec_is_canonical_va(va: nat, half_limit: nat, high_start: nat) -> bool {
    va < half_limit || va >= high_start
}

pub proof fn lemma_canonical_halves_disjoint(va: nat, half_limit: nat, high_start: nat)
    requires
        half_limit < high_start,
        spec_is_canonical_va(va, half_limit, high_start),
    ensures
        !(va >= half_limit && va < high_start),
{
}

pub struct SpecPmpEntry {
    pub active: bool,
    pub start: nat,
    pub end: nat,
    pub permits: bool,
    pub locked: bool,
}

pub open spec fn spec_entry_overlaps(e: SpecPmpEntry, acc_start: nat, acc_end: nat) -> bool {
    e.active && acc_start < e.end && acc_end > e.start
}

pub open spec fn spec_entry_covers(e: SpecPmpEntry, acc_start: nat, acc_end: nat) -> bool {
    acc_start >= e.start && acc_end <= e.end
}

pub open spec fn spec_pmp_eval_from(
    entries: Seq<SpecPmpEntry>,
    idx: nat,
    acc_start: nat,
    acc_end: nat,
    is_machine_mode: bool,
) -> bool
    decreases entries.len() - idx,
{
    if idx >= entries.len() {
        is_machine_mode
    } else {
        let e = entries[idx as int];
        if spec_entry_overlaps(e, acc_start, acc_end) {
            if !spec_entry_covers(e, acc_start, acc_end) {
                false
            } else if is_machine_mode && !e.locked {
                true
            } else {
                e.permits
            }
        } else {
            spec_pmp_eval_from(entries, idx + 1, acc_start, acc_end, is_machine_mode)
        }
    }
}

/// If `entries` and `other` agree on all indices `< j` and entry `i < j` is the
/// lowest overlapping entry (or overlaps before `j`), mutating `j` never changes the decision.
pub proof fn lemma_pmp_lowest_index_determines_access(
    entries: Seq<SpecPmpEntry>,
    mutated: Seq<SpecPmpEntry>,
    idx: nat,
    i: nat,
    j: nat,
    acc_start: nat,
    acc_end: nat,
    is_machine_mode: bool,
)
    requires
        entries.len() == mutated.len(),
        idx <= i && i < j && j < entries.len(),
        forall|k: int| 0 <= k < j ==> entries[k] == mutated[k],
        spec_entry_overlaps(entries[i as int], acc_start, acc_end),
    ensures
        spec_pmp_eval_from(entries, idx, acc_start, acc_end, is_machine_mode)
            == spec_pmp_eval_from(mutated, idx, acc_start, acc_end, is_machine_mode),
    decreases i - idx,
{
    if idx == i {
        assert(entries[idx as int] == mutated[idx as int]);
    } else {
        assert(entries[idx as int] == mutated[idx as int]);
        if !spec_entry_overlaps(entries[idx as int], acc_start, acc_end) {
            lemma_pmp_lowest_index_determines_access(
                entries,
                mutated,
                idx + 1,
                i,
                j,
                acc_start,
                acc_end,
                is_machine_mode,
            );
        }
    }
}

/// If entry `i` is reached and overlaps `[acc_start, acc_end)` without fully covering it,
/// `spec_pmp_eval_from` denies access regardless of higher-index entries.
pub proof fn lemma_pmp_partial_overlap_denies(
    entries: Seq<SpecPmpEntry>,
    i: nat,
    acc_start: nat,
    acc_end: nat,
    is_machine_mode: bool,
)
    requires
        i < entries.len(),
        forall|k: int| 0 <= k < i ==> !spec_entry_overlaps(entries[k], acc_start, acc_end),
        spec_entry_overlaps(entries[i as int], acc_start, acc_end),
        !spec_entry_covers(entries[i as int], acc_start, acc_end),
    ensures
        !spec_pmp_eval_from(entries, 0, acc_start, acc_end, is_machine_mode),
{
    lemma_pmp_partial_overlap_denies_from(entries, 0, i, acc_start, acc_end, is_machine_mode);
}

proof fn lemma_pmp_partial_overlap_denies_from(
    entries: Seq<SpecPmpEntry>,
    idx: nat,
    i: nat,
    acc_start: nat,
    acc_end: nat,
    is_machine_mode: bool,
)
    requires
        idx <= i && i < entries.len(),
        forall|k: int| idx <= k < i ==> !spec_entry_overlaps(entries[k], acc_start, acc_end),
        spec_entry_overlaps(entries[i as int], acc_start, acc_end),
        !spec_entry_covers(entries[i as int], acc_start, acc_end),
    ensures
        !spec_pmp_eval_from(entries, idx, acc_start, acc_end, is_machine_mode),
    decreases i - idx,
{
    if idx < i {
        assert(!spec_entry_overlaps(entries[idx as int], acc_start, acc_end));
        lemma_pmp_partial_overlap_denies_from(
            entries,
            idx + 1,
            i,
            acc_start,
            acc_end,
            is_machine_mode,
        );
    }
}

} // verus!
