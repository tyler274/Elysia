// Unbounded Verus invariants for RT-M7 flight-recorder seqlock telemetry,
// trampoline stack-switch safety, and x86_64 page-fault flag masking (DAB-229, DAB-226).

use vstd::prelude::*;

verus! {

pub const ELYSIA_ALT_STACK_MIN_BYTES: u64 = 16_384;
pub const ELYSIA_TRAMPOLINE_SP_ALIGN: u64 = 16;
pub const ELYSIA_TRAMPOLINE_RED_ZONE_BYTES: u64 = 512;
pub const ELYSIA_FLIGHT_RECORD_SIZE: usize = 48;
pub const ELYSIA_TRAMPOLINE_CONTRACT_SIZE: usize = 40;
pub const ELYSIA_FAULT_ACCESS_MASK: u32 = 0x0F;

pub open spec fn spec_is_aligned_16(x: u64) -> bool {
    (x & 15u64) == 0u64
}

pub open spec fn spec_stamp_committed(s: u64) -> bool {
    s > 0u64 && (s & 1u64) == 0u64
}

pub open spec fn spec_valid_trampoline(
    base: u64,
    size: u64,
    resume_ip: u64,
    resume_sp: u64,
    headroom: u64,
    fault_sp: u64,
    is_overflow: bool,
) -> bool {
    let req = if headroom < ELYSIA_TRAMPOLINE_RED_ZONE_BYTES {
        ELYSIA_TRAMPOLINE_RED_ZONE_BYTES
    } else {
        headroom
    };
    base != 0u64
        && size >= ELYSIA_ALT_STACK_MIN_BYTES
        && spec_is_aligned_16(base)
        && spec_is_aligned_16(size)
        && base <= u64::MAX - size
        && resume_ip != 0u64
        && spec_is_aligned_16(resume_sp)
        && req <= size
        && resume_sp >= base + req
        && resume_sp <= base + size
        && (!is_overflow || fault_sp < base || fault_sp >= base + size)
}

proof fn lemma_trampoline_bounds_safe(
    base: u64,
    size: u64,
    resume_ip: u64,
    resume_sp: u64,
    headroom: u64,
    fault_sp: u64,
    is_overflow: bool,
)
    requires
        spec_valid_trampoline(base, size, resume_ip, resume_sp, headroom, fault_sp, is_overflow),
    ensures
        base + ELYSIA_TRAMPOLINE_RED_ZONE_BYTES <= resume_sp,
        resume_sp <= base + size,
        spec_is_aligned_16(resume_sp),
        is_overflow ==> (fault_sp < base || fault_sp >= base + size),
{
    let req = if headroom < ELYSIA_TRAMPOLINE_RED_ZONE_BYTES {
        ELYSIA_TRAMPOLINE_RED_ZONE_BYTES
    } else {
        headroom
    };
    assert(req >= ELYSIA_TRAMPOLINE_RED_ZONE_BYTES);
    assert(base + req >= base + ELYSIA_TRAMPOLINE_RED_ZONE_BYTES);
}

proof fn lemma_ring_mask_in_bounds(seq: u64, cap: u64)
    requires
        seq > 0u64,
        cap > 0u64,
        (cap & ((cap - 1u64) as u64)) == 0u64,
    ensures
        (((seq - 1u64) as u64) & ((cap - 1u64) as u64)) < cap,
{
    let idx = (seq - 1u64) as u64;
    let mask = (cap - 1u64) as u64;
    assert((idx & mask) <= mask) by (bit_vector);
}

proof fn lemma_seqlock_commit_transitions_even_to_odd_to_even(s: u64)
    requires
        (s & 1u64) == 0u64,
        s <= u64::MAX - 2u64,
    ensures
        (((s + 1u64) as u64) & 1u64) == 1u64,
        spec_stamp_committed((s + 2u64) as u64),
{
    assert(((s & 1u64) == 0u64 && s <= 0xffff_ffff_ffff_fffdu64) ==> ((add(s, 1u64) & 1u64) == 1u64)) by (bit_vector);
    assert(((s & 1u64) == 0u64 && s <= 0xffff_ffff_ffff_fffdu64) ==> ((add(s, 2u64) & 1u64) == 0u64 && add(s, 2u64) > 0u64)) by (bit_vector);
}

proof fn lemma_pf_flags_always_masked(raw: u32)
    ensures
        ((raw & ELYSIA_FAULT_ACCESS_MASK) & !ELYSIA_FAULT_ACCESS_MASK) == 0u32,
{
    assert(((raw & 0x0Fu32) & !0x0Fu32) == 0u32) by (bit_vector);
}

proof fn lemma_pinned_abi_constants_distinct_and_aligned()
    ensures
        ELYSIA_ALT_STACK_MIN_BYTES % ELYSIA_TRAMPOLINE_SP_ALIGN == 0,
        ELYSIA_TRAMPOLINE_RED_ZONE_BYTES % ELYSIA_TRAMPOLINE_SP_ALIGN == 0,
        ELYSIA_FLIGHT_RECORD_SIZE % 8 == 0,
        ELYSIA_TRAMPOLINE_CONTRACT_SIZE % 8 == 0,
{
}

fn main() {}

} // verus!
