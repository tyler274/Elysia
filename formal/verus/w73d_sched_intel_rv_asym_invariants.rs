//! Unbounded Verus specification and proofs for Wave 73 Track 73D
//! (`DAB-1279`, `DAB-1213`): Intel/RISC-V CPUFreq, asymmetric scheduler,
//! scheduling policy, and weight/priority hardening.
//!
//! Zero `assume`, `admit`, `external_body`, `unsafe`, or axioms.

use vstd::prelude::*;

verus! {

pub const MSR_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const CPUID_POISON_U32: u32 = 0xFFFF_FFFF;
pub const CSR_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const SCHED_CAPACITY_SCALE: u32 = 1024;
pub const MAX_RT_PRIO: u8 = 99;
pub const DEADLINE_RT_PRIO: u8 = 100;
pub const MIN_SCHED_WEIGHT: u64 = 1;
pub const MAX_SCHED_WEIGHT: u64 = 88761;

pub open spec fn hwp_caps_valid(raw: u64, lowest: u8, highest: u8, guaranteed: u8, most_eff: u8) -> bool {
    raw != MSR_POISON_U64
        && highest > 0
        && lowest <= highest
        && guaranteed <= highest
        && most_eff <= highest
}

pub open spec fn opp_entry_valid(freq_khz: u32, perf: u32, cost: u64) -> bool {
    freq_khz > 0
        && freq_khz < CPUID_POISON_U32
        && perf > 0
        && perf <= SCHED_CAPACITY_SCALE
        && cost < MSR_POISON_U64
}

pub open spec fn core_desc_checked_valid(cap_orig: u32, asym_prio: u16, cost_q8: u32) -> bool {
    cap_orig >= 1
        && cap_orig <= SCHED_CAPACITY_SCALE
        && asym_prio < 0xFFFF
        && cost_q8 < CPUID_POISON_U32
}

pub open spec fn rt_prio_valid(prio: u8) -> bool {
    prio <= DEADLINE_RT_PRIO
}

pub open spec fn sched_weight_valid(w: u64) -> bool {
    w >= MIN_SCHED_WEIGHT && w <= MAX_SCHED_WEIGHT
}

pub open spec fn clamp_weight(w: u64) -> u64 {
    if w < MIN_SCHED_WEIGHT {
        MIN_SCHED_WEIGHT
    } else if w > MAX_SCHED_WEIGHT {
        MAX_SCHED_WEIGHT
    } else {
        w
    }
}

pub open spec fn rv_sample_allowed(cycles: u64, time: u64) -> bool {
    cycles != CSR_POISON_U64 && time != CSR_POISON_U64
}

pub proof fn proof_intel_msr_poison_rejected(raw: u64, lowest: u8, highest: u8, guaranteed: u8, most_eff: u8)
    ensures
        raw == MSR_POISON_U64 ==> !hwp_caps_valid(raw, lowest, highest, guaranteed, most_eff),
        hwp_caps_valid(raw, lowest, highest, guaranteed, most_eff) ==> (highest > 0 && lowest <= highest),
{
}

pub proof fn proof_intel_cpuid_poison_distinct()
    ensures
        CPUID_POISON_U32 == 0xFFFF_FFFF,
        MSR_POISON_U64 == 0xFFFF_FFFF_FFFF_FFFF,
{
}

pub proof fn proof_rv_csr_poison_rejected(cycles: u64, time: u64)
    ensures
        (cycles == CSR_POISON_U64 || time == CSR_POISON_U64) ==> !rv_sample_allowed(cycles, time),
{
}

pub proof fn proof_opp_bounds_exclude_zero_and_poison(freq_khz: u32, perf: u32, cost: u64)
    ensures
        opp_entry_valid(freq_khz, perf, cost) ==> (
            freq_khz > 0
            && freq_khz < CPUID_POISON_U32
            && perf >= 1
            && perf <= SCHED_CAPACITY_SCALE
            && cost < MSR_POISON_U64
        ),
{
}

pub proof fn proof_core_desc_bounds(cap_orig: u32, asym_prio: u16, cost_q8: u32)
    ensures
        core_desc_checked_valid(cap_orig, asym_prio, cost_q8) ==> (
            cap_orig >= 1 && cap_orig <= SCHED_CAPACITY_SCALE
        ),
{
}

pub proof fn proof_eff_cap_clamped(cap: u32, cap_orig: u32)
    requires
        cap_orig >= 1,
        cap_orig <= SCHED_CAPACITY_SCALE,
    ensures
        (if cap > cap_orig { cap_orig } else { cap }) <= cap_orig,
        (if cap > cap_orig { cap_orig } else { cap }) <= SCHED_CAPACITY_SCALE,
{
}

pub proof fn proof_rt_prio_domain_ordered(prio: u8)
    ensures
        MAX_RT_PRIO < DEADLINE_RT_PRIO,
        rt_prio_valid(prio) ==> prio <= 100,
        prio > DEADLINE_RT_PRIO ==> !rt_prio_valid(prio),
{
}

pub proof fn proof_sched_weight_clamped_in_range(w: u64)
    ensures
        sched_weight_valid(clamp_weight(w)),
        w == 0 ==> !sched_weight_valid(w),
        w > MAX_SCHED_WEIGHT ==> !sched_weight_valid(w),
{
}

pub proof fn proof_sched_weight_idempotent(w: u64)
    ensures
        clamp_weight(clamp_weight(w)) == clamp_weight(w),
{
}

} // verus!

fn main() {}
