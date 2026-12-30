//! Verus formal invariants for Wave 70 Track 70E (`DAB-330`, `DAB-532`, `DAB-1213`):
//! Zen 5 L3 CAT/CDP/MBA validation, `IA32_PQR_ASSOC` bounds, ARM64 SCMI v3.x
//! framing bounds, CPPC clamping, AMU wrap-safe deltas, and EAS overflow safety.

use vstd::prelude::*;

verus! {

/// Mirrors `cpufreq_amd::cat_mba::HW_POISON_U64`.
pub const HW_POISON_U64: u64 = 18_446_744_073_709_551_615u64;
/// Mirrors `cpufreq_amd::cat_mba::MAX_L3_CAT_WAY_BITS`.
pub const MAX_L3_CAT_WAY_BITS: u32 = 32;
/// Mirrors `cpufreq_amd::cat_mba::MAX_CLOS_IDS`.
pub const MAX_CLOS_IDS: u16 = 128;
/// Mirrors `cpufreq_amd::cat_mba::MBA_MAX_THROTTLE_PCT`.
pub const MBA_MAX_THROTTLE_PCT: u8 = 90;
/// Mirrors `cpufreq_arm::scmi::SCMI_MAX_MSG_BYTES`.
pub const SCMI_MAX_MSG_BYTES: usize = 512;
/// Mirrors `cpufreq_arm::amu::AMU_POISON_COUNTER`.
pub const AMU_POISON_COUNTER: u64 = 18_446_744_073_709_551_615u64;

/// Spec model for a valid non-zero CAT bitmask width and CLOS ID envelope.
pub open spec fn valid_cat_caps(cbm_len: u32, clos_count: u16, mba_max_pct: u8) -> bool {
    1 <= cbm_len && cbm_len <= MAX_L3_CAT_WAY_BITS
        && 1 <= clos_count && clos_count <= MAX_CLOS_IDS
        && mba_max_pct <= MBA_MAX_THROTTLE_PCT
}

/// Spec model for CLOS ID validation.
pub open spec fn clos_id_ok(clos_id: u16, clos_count: u16) -> bool {
    1 <= clos_count && clos_count <= MAX_CLOS_IDS && clos_id < clos_count
}

/// Spec model for MBA throttle clamping.
pub open spec fn clamp_mba_pct(requested_pct: u8, mba_max_pct: u8) -> u8 {
    let cap = if mba_max_pct < MBA_MAX_THROTTLE_PCT {
        mba_max_pct
    } else {
        MBA_MAX_THROTTLE_PCT
    };
    if requested_pct > cap { cap } else { requested_pct }
}

/// Spec model for `validate_scmi_frame` length and poison gates.
pub open spec fn scmi_frame_ok(
    frame_len: usize,
    max_payload_bytes: usize,
    raw_hdr: u32,
) -> bool {
    max_payload_bytes <= SCMI_MAX_MSG_BYTES
        && frame_len >= 4
        && (frame_len - 4) <= max_payload_bytes
        && raw_hdr != u32::MAX
}

/// Spec model for CPPC capability ordering and clamped control triple.
pub open spec fn cppc_caps_ok(lowest: u32, lownonlin: u32, nominal: u32, highest: u32) -> bool {
    lowest > 0 && lowest <= lownonlin && lownonlin <= nominal && nominal <= highest
}

pub open spec fn clamp_u32(val: u32, lo: u32, hi: u32) -> u32 {
    if val < lo {
        lo
    } else if val > hi {
        hi
    } else {
        val
    }
}

/// Spec model for AMU wrap-safe delta with poison rejection.
pub open spec fn amu_delta_ok(prev: u64, cur: u64) -> Option<u64> {
    if prev == AMU_POISON_COUNTER || cur == AMU_POISON_COUNTER {
        None
    } else if cur >= prev {
        Some((cur - prev) as u64)
    } else {
        Some(((u64::MAX as int - prev as int) + 1 + cur as int) as u64)
    }
}

/// Spec model for EAS checked energy multiplication.
pub open spec fn eas_checked_energy_ok(cost: u64, sum_util: u64) -> bool {
    cost as nat * sum_util as nat <= u64::MAX as nat
}

proof fn lemma_mba_throttle_clamped(requested_pct: u8, mba_max_pct: u8)
    ensures
        clamp_mba_pct(requested_pct, mba_max_pct) <= MBA_MAX_THROTTLE_PCT,
        mba_max_pct <= MBA_MAX_THROTTLE_PCT
            ==> clamp_mba_pct(requested_pct, mba_max_pct) <= mba_max_pct,
{
}

proof fn lemma_poison_always_rejected(frame_len: usize, max_payload: usize, cur: u64)
    ensures
        !scmi_frame_ok(frame_len, max_payload, u32::MAX),
        amu_delta_ok(AMU_POISON_COUNTER, cur).is_none(),
        amu_delta_ok(cur, AMU_POISON_COUNTER).is_none(),
{
}

proof fn lemma_cppc_clamp_preserves_order(
    lowest: u32,
    lownonlin: u32,
    nominal: u32,
    highest: u32,
    req_min: u32,
    req_max: u32,
    req_des: u32,
)
    requires
        cppc_caps_ok(lowest, lownonlin, nominal, highest),
    ensures
        ({
            let lo = clamp_u32(req_min, lowest, highest);
            let hi = clamp_u32(req_max, lo, highest);
            let des = clamp_u32(req_des, lo, hi);
            lowest <= lo && lo <= des && des <= hi && hi <= highest
        }),
{
}

proof fn lemma_scmi_frame_bounded(frame_len: usize, max_payload: usize, raw_hdr: u32)
    requires
        scmi_frame_ok(frame_len, max_payload, raw_hdr),
    ensures
        frame_len >= 4,
        (frame_len - 4) <= SCMI_MAX_MSG_BYTES,
        raw_hdr != u32::MAX,
{
}

proof fn lemma_eas_energy_no_overflow(cost: u64, sum_util: u64)
    requires
        eas_checked_energy_ok(cost, sum_util),
    ensures
        (cost as nat * sum_util as nat) <= u64::MAX as nat,
{
}

proof fn lemma_non_vacuity()
    ensures
        valid_cat_caps(16, 16, 90),
        clos_id_ok(0, 16),
        !clos_id_ok(16, 16),
        scmi_frame_ok(24, 512, 0x0000_4C04),
        !scmi_frame_ok(24, 513, 0x0000_4C04),
        cppc_caps_ok(40, 60, 100, 200),
        amu_delta_ok((u64::MAX - 5) as u64, 4) == Some(10u64),
        eas_checked_energy_ok(100, 200),
        !eas_checked_energy_ok(u64::MAX, 2),
{
}

} // verus!

fn main() {}
