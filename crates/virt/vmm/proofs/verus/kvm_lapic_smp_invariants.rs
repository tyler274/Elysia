// Standalone Verus formal model for Wave 28 Track 28A (DAB-3632):
// KVM Local APIC PPR dominance, vector delivery priority gate,
// SIPI state-machine guard, and CS base/selector encoding.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const LAPIC_STATE_SIZE: usize = 1024usize;
pub const SIPI_CR0_VALUE: u64 = 0x30u64;
pub const SIPI_RFLAGS_VALUE: u64 = 0x2u64;
pub const REAL_MODE_CS_ATTRIB: u16 = 0x009Bu16;
pub const REAL_MODE_CS_LIMIT: u32 = 0xFFFFu32;
pub const KVM_MP_STATE_RUNNABLE_VAL: u32 = 0u32;
pub const KVM_MP_STATE_INIT_RECEIVED_VAL: u32 = 2u32;

proof fn bv_ppr_facts(tpr: u32, isrv: u8)
    ensures
        (tpr & 0xFFu32) <= 0xFFu32,
        ((tpr & 0xFFu32) & 0xF0u32) == (tpr & 0xF0u32),
        ((tpr & 0xF0u32) & 0xF0u32) == (tpr & 0xF0u32),
        (((isrv as u32) & 0xF0u32) & 0xF0u32) == ((isrv as u32) & 0xF0u32),
{
    assert((tpr & 0xFFu32) <= 0xFFu32) by (bit_vector);
    assert(((tpr & 0xFFu32) & 0xF0u32) == (tpr & 0xF0u32)) by (bit_vector);
    assert(((tpr & 0xF0u32) & 0xF0u32) == (tpr & 0xF0u32)) by (bit_vector);
    assert((((isrv as u32) & 0xF0u32) & 0xF0u32) == ((isrv as u32) & 0xF0u32)) by (bit_vector);
}

proof fn bv_vector_nonzero_class_ge_16(vector: u8, ppr: u32)
    requires
        ((vector as u32) & 0xF0u32) > (ppr & 0xF0u32),
    ensures
        vector >= 16u8,
{
    assert((((vector as u32) & 0xF0u32) > (ppr & 0xF0u32)) ==> vector >= 16u8) by (bit_vector);
}

pub fn compute_ppr(tpr: u32, isrv: u8) -> (ppr: u32)
    ensures
        ppr <= 0xFFu32,
        (ppr & 0xF0u32) >= (tpr & 0xF0u32),
        (ppr & 0xF0u32) >= ((isrv as u32) & 0xF0u32),
        (tpr & 0xF0u32) >= ((isrv as u32) & 0xF0u32) ==> ppr == (tpr & 0xFFu32),
        (tpr & 0xF0u32) < ((isrv as u32) & 0xF0u32) ==> ppr == ((isrv as u32) & 0xF0u32),
{
    proof {
        bv_ppr_facts(tpr, isrv);
    }
    let tpr_byte = tpr & 0xFFu32;
    let tpr_class = tpr_byte & 0xF0u32;
    let isr_class = (isrv as u32) & 0xF0u32;
    if tpr_class >= isr_class {
        tpr_byte
    } else {
        proof {
            assert(((isrv as u32) & 0xF0u32) <= 0xFFu32) by (bit_vector);
        }
        isr_class
    }
}

pub fn can_deliver_vector(vector: u8, ppr: u32) -> (allowed: bool)
    ensures
        allowed == (((vector as u32) & 0xF0u32) > (ppr & 0xF0u32)),
        allowed ==> vector >= 16u8,
{
    let vec_class = (vector as u32) & 0xF0u32;
    let ppr_class = ppr & 0xF0u32;
    let allowed = vec_class > ppr_class;
    proof {
        if allowed {
            bv_vector_nonzero_class_ge_16(vector, ppr);
        }
    }
    allowed
}

pub fn sipi_cs_selector(vector: u8) -> (sel: u16)
    ensures
        sel == ((vector as u16) << 8),
        (sel & 0xFFu16) == 0u16,
{
    let sel = (vector as u16) << 8;
    proof {
        assert((((vector as u16) << 8) & 0xFFu16) == 0u16) by (bit_vector);
    }
    sel
}

pub fn sipi_cs_base(vector: u8) -> (base: u64)
    ensures
        base == ((vector as u64) << 12),
        (base & 0xFFFu64) == 0u64,
        base <= 0x000F_F000u64,
{
    let base = (vector as u64) << 12;
    proof {
        assert((((vector as u64) << 12) & 0xFFFu64) == 0u64) by (bit_vector);
        assert(((vector as u64) << 12) <= 0x000F_F000u64) by (bit_vector);
    }
    base
}

pub proof fn proof_delivered_vector_beats_tpr_and_isrv(vector: u8, tpr: u32, isrv: u8)
    requires
        ((vector as u32) & 0xF0u32) > (if (tpr & 0xF0u32) >= ((isrv as u32) & 0xF0u32) {
            tpr & 0xF0u32
        } else {
            (isrv as u32) & 0xF0u32
        }),
    ensures
        ((vector as u32) & 0xF0u32) > (tpr & 0xF0u32),
        ((vector as u32) & 0xF0u32) > ((isrv as u32) & 0xF0u32),
        vector >= 16u8,
{
    bv_vector_nonzero_class_ge_16(vector, tpr);
}

} // verus!

fn main() {}
