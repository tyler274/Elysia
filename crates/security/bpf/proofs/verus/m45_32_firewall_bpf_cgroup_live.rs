use vstd::prelude::*;

verus! {

pub const MAX_TABLES: usize = 8;
pub const MAX_PRUNE_STATES_PER_PC: usize = 32;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_MULTI: u16 = 2;
pub const NLM_F_DUMP: u16 = 768;

pub open spec fn spec_tnum_wf(v: u64, m: u64) -> bool {
    (v & m) == 0u64
}

pub open spec fn spec_tnum_contains(v: u64, m: u64, x: u64) -> bool {
    (x & !m) == (v & !m)
}

pub open spec fn spec_tnum_subsumes(pv: u64, pm: u64, cv: u64, cm: u64) -> bool {
    (pm | cm) == pm && (pv & !pm) == (cv & !pm)
}

pub proof fn lemma_tnum_subsumes_reflexive(v: u64, m: u64)
    requires
        spec_tnum_wf(v, m),
    ensures
        spec_tnum_subsumes(v, m, v, m),
{
    assert((m | m) == m) by (bit_vector);
}

pub proof fn lemma_tnum_subsumes_sound(pv: u64, pm: u64, cv: u64, cm: u64, x: u64)
    requires
        spec_tnum_wf(pv, pm),
        spec_tnum_wf(cv, cm),
        spec_tnum_subsumes(pv, pm, cv, cm),
        spec_tnum_contains(cv, cm, x),
    ensures
        spec_tnum_contains(pv, pm, x),
{
    assert(
        ((pm | cm) == pm
            && (pv & !pm) == (cv & !pm)
            && (x & !cm) == (cv & !cm))
            ==> (x & !pm) == (pv & !pm)
    ) by (bit_vector);
}

pub proof fn lemma_tnum_subsumes_transitive(
    av: u64, am: u64,
    bv: u64, bm: u64,
    cv: u64, cm: u64,
)
    requires
        spec_tnum_subsumes(av, am, bv, bm),
        spec_tnum_subsumes(bv, bm, cv, cm),
    ensures
        spec_tnum_subsumes(av, am, cv, cm),
{
    assert(
        ((am | bm) == am
            && (bm | cm) == bm
            && (av & !am) == (bv & !am)
            && (bv & !bm) == (cv & !bm))
            ==> ((am | cm) == am && (av & !am) == (cv & !am))
    ) by (bit_vector);
}

pub fn check_table_cap(count: usize) -> (ok: bool)
    ensures
        ok == (count < MAX_TABLES),
{
    count < MAX_TABLES
}

pub fn smoke_checks() {
    assert(MAX_TABLES >= 6);
    assert(MAX_PRUNE_STATES_PER_PC > 0);
    assert(NLMSG_DONE == 3u16);
    assert(NLM_F_MULTI == 2u16);
    assert(NLM_F_DUMP == 0x0300u16);
    proof {
        assert(spec_tnum_wf(0x12u64, 0x0du64)) by (bit_vector);
        lemma_tnum_subsumes_reflexive(0x12u64, 0x0du64);
    }
}

} // verus!

fn main() {}
