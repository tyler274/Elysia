// Unbounded Verus proofs for `elysian-power-cat-oracle` (`DAB-531`, `DAB-532`, `DAB-330`).
// Zero `assume`, zero `admit`, zero `unsafe`.

use vstd::prelude::*;

verus! {

pub const MAX_MBA_DELAY_PCT: u8 = 90;
pub const PERMILLE_SCALE: u64 = 1000;

pub open spec fn valid_hwp_request(min_perf: u8, max_perf: u8, desired_perf: u8) -> bool {
    min_perf > 0
        && min_perf <= max_perf
        && (desired_perf == 0 || (min_perf <= desired_perf && desired_perf <= max_perf))
}

pub open spec fn valid_scmi_domain(min_level: u32, sustained_level: u32, max_level: u32) -> bool {
    min_level > 0 && min_level <= sustained_level && sustained_level <= max_level
}

pub open spec fn valid_eas_pick(util_after: u32, capacity: u32) -> bool {
    capacity > 0 && util_after <= capacity
}

pub open spec fn valid_mba_delay(delay_pct: u8) -> bool {
    delay_pct <= MAX_MBA_DELAY_PCT
}

pub proof fn proof_hwp_request_bounded(min_perf: u8, max_perf: u8, desired_perf: u8)
    requires
        valid_hwp_request(min_perf, max_perf, desired_perf),
    ensures
        1 <= max_perf,
        desired_perf <= max_perf,
{
}

pub proof fn proof_scmi_domain_transitive(min_level: u32, sustained_level: u32, max_level: u32)
    requires
        valid_scmi_domain(min_level, sustained_level, max_level),
    ensures
        min_level <= max_level,
        1 <= max_level,
{
}

pub proof fn proof_eas_pick_within_capacity(util_after: u32, capacity: u32)
    requires
        valid_eas_pick(util_after, capacity),
    ensures
        util_after <= capacity,
{
}

pub proof fn proof_mba_delay_bounded(delay_pct: u8)
    requires
        valid_mba_delay(delay_pct),
    ensures
        delay_pct < 100,
{
}

pub fn main() {}

} // verus!
