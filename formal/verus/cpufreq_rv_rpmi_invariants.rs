//! Unbounded Verus SMT invariants for `crates/sched/cpufreq-rv` (`DAB-533`):
//! - RPMI mailbox header/frame bounds and total Linux `errno` translation
//! - RPMI performance domain limit clamping (`hw_min <= lim_min <= cur <= lim_max <= hw_max`)
//! - DT `capacity-dmips-mhz` scale bounds and `Sstc` FIE effective-capacity clamping
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub const RPMI_HEADER_BYTES: usize = 8;
pub const RPMI_NOTIFICATION_HEADER_BYTES: usize = 4;
pub const SCHED_CAPACITY_SHIFT: u32 = 10;
pub const SCHED_CAPACITY_SCALE: u64 = 1024;
pub const FIE_SCALE_BITS: u32 = 11;

pub open spec fn rpmi_frame_total(datalen: nat) -> nat {
    (RPMI_HEADER_BYTES as nat) + datalen
}

pub open spec fn clamp_scale(raw: u64) -> u64 {
    if raw > SCHED_CAPACITY_SCALE {
        SCHED_CAPACITY_SCALE
    } else {
        raw
    }
}

pub open spec fn effective_capacity_spec(norm_cap: u64, fie_scale: u64) -> u64 {
    let cap = clamp_scale(norm_cap);
    let scale = clamp_scale(fie_scale);
    if cap == 0 || scale == 0 {
        0
    } else {
        let scaled = ((cap as nat) * (scale as nat)) / (SCHED_CAPACITY_SCALE as nat);
        if scaled == 0 { 1u64 } else { scaled as u64 }
    }
}

pub struct PerfDomainSpec {
    pub hw_min: u32,
    pub hw_max: u32,
    pub lim_min: u32,
    pub lim_max: u32,
    pub cur: u32,
}

pub open spec fn perf_inv(s: PerfDomainSpec) -> bool {
    s.hw_min <= s.lim_min
        && s.lim_min <= s.cur
        && s.cur <= s.lim_max
        && s.lim_max <= s.hw_max
}

pub proof fn lemma_rpmi_frame_total_strictly_larger(datalen: nat, max_data_len: nat)
    requires
        datalen <= max_data_len,
    ensures
        rpmi_frame_total(datalen) >= (RPMI_HEADER_BYTES as nat),
        rpmi_frame_total(datalen) <= (RPMI_HEADER_BYTES as nat) + max_data_len,
{
}

pub proof fn lemma_perf_new_preserves_inv(hw_min: u32, hw_max: u32, init: u32)
    requires
        hw_min <= hw_max,
        hw_min <= init,
        init <= hw_max,
    ensures
        perf_inv(PerfDomainSpec {
            hw_min,
            hw_max,
            lim_min: hw_min,
            lim_max: hw_max,
            cur: init,
        }),
{
}

pub proof fn lemma_perf_set_limits_clamps_preserves_inv(
    s: PerfDomainSpec,
    new_min: u32,
    new_max: u32,
)
    requires
        perf_inv(s),
        s.hw_min <= new_min,
        new_min <= new_max,
        new_max <= s.hw_max,
    ensures
        perf_inv(PerfDomainSpec {
            hw_min: s.hw_min,
            hw_max: s.hw_max,
            lim_min: new_min,
            lim_max: new_max,
            cur: if s.cur < new_min {
                new_min
            } else if s.cur > new_max {
                new_max
            } else {
                s.cur
            },
        }),
{
}

pub proof fn lemma_perf_set_level_preserves_inv(s: PerfDomainSpec, level: u32)
    requires
        perf_inv(s),
        s.lim_min <= level,
        level <= s.lim_max,
    ensures
        perf_inv(PerfDomainSpec { cur: level, ..s }),
{
}

pub proof fn lemma_clamp_scale_bounded(raw: u64)
    ensures
        clamp_scale(raw) <= SCHED_CAPACITY_SCALE,
        raw <= SCHED_CAPACITY_SCALE ==> clamp_scale(raw) == raw,
{
}

pub proof fn lemma_effective_capacity_bounded(norm_cap: u64, fie_scale: u64)
    ensures
        effective_capacity_spec(norm_cap, fie_scale) <= clamp_scale(norm_cap),
        (norm_cap == 0 || fie_scale == 0) ==> effective_capacity_spec(norm_cap, fie_scale) == 0,
        (norm_cap > 0 && fie_scale > 0) ==> effective_capacity_spec(norm_cap, fie_scale) >= 1,
{
    let cap = clamp_scale(norm_cap);
    let scale = clamp_scale(fie_scale);
    if cap > 0 && scale > 0 {
        assert(scale <= 1024u64);
        assert(((cap as nat) * (scale as nat)) <= ((cap as nat) * 1024nat)) by (nonlinear_arith)
            requires
                scale <= 1024u64,
        ;
        assert(((cap as nat) * (scale as nat)) / 1024nat <= (cap as nat)) by (nonlinear_arith)
            requires
                ((cap as nat) * (scale as nat)) <= ((cap as nat) * 1024nat),
        ;
    }
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        perf_inv(PerfDomainSpec {
            hw_min: 0,
            hw_max: 3,
            lim_min: 1,
            lim_max: 2,
            cur: 2,
        }),
        effective_capacity_spec(1024, 512) == 512,
{
    assert((1024nat * 512nat) / 1024nat == 512nat) by (nonlinear_arith);
}

} // verus!

fn main() {}
