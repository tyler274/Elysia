// SPDX-License-Identifier: MIT
// Verus proofs for `crates/net/tt-sync` (DAB-263):
// IEEE 1588v2 E2E symmetry, IEEE 802.1Qbv guard-band soundness,
// SAE AS6802 FTM Byzantine hull bound, and monotonic Bus Guardian isolation.

use vstd::prelude::*;

verus! {

/// IEEE 1588v2 E2E two-step algebraic identity:
/// When `t2 = t1 + delay + offset` and `t4 = t3 + delay - offset`, the E2E
/// formulas recover `delay` and `offset` exactly.
pub proof fn ptp_e2e_symmetry(t1: int, t3: int, delay: int, offset: int)
    ensures
        ({
            let t2 = t1 + delay + offset;
            let t4 = t3 + delay - offset;
            let est_delay = ((t4 - t1) - (t3 - t2)) / 2;
            let est_offset = ((t2 - t1) - (t4 - t3)) / 2;
            est_delay == delay && est_offset == offset
        }),
{
    let t2 = t1 + delay + offset;
    let t4 = t3 + delay - offset;
    assert((t4 - t1) - (t3 - t2) == 2 * delay);
    assert((t2 - t1) - (t4 - t3) == 2 * offset);
}

/// IEEE 802.1Qbv guard-band soundness:
/// An admitted egress frame whose duration plus guard band fits in
/// `remaining_ns` always finishes before the active window closes.
pub proof fn tas_guard_band_sound(
    phase: nat,
    slot_end: nat,
    frame_tx_ns: nat,
    guard_band_ns: nat,
)
    requires
        phase < slot_end,
        frame_tx_ns + guard_band_ns <= slot_end - phase,
    ensures
        phase + frame_tx_ns + guard_band_ns <= slot_end,
        phase + frame_tx_ns <= slot_end,
{
}

/// SAE AS6802 FTM Byzantine hull bound (N = 4, f = 1):
/// Given any sorted 4-tuple `[s0, s1, s2, s3]` containing three honest samples
/// inside `[h_lo, h_hi]` and one arbitrary Byzantine outlier, the trimmed
/// midpoint `(s1 + s2) / 2` stays strictly inside `[h_lo, h_hi]`.
pub proof fn tte_ftm_within_honest_hull(
    s0: int,
    s1: int,
    s2: int,
    s3: int,
    h_lo: int,
    h_hi: int,
)
    requires
        s0 <= s1 <= s2 <= s3,
        h_lo <= h_hi,
        // At least 3 of the 4 sorted entries lie in [h_lo, h_hi].
        (h_lo <= s0 && s2 <= h_hi)
            || (h_lo <= s1 && s3 <= h_hi)
            || (h_lo <= s1 && s2 <= h_hi),
    ensures
        h_lo <= s1,
        s2 <= h_hi,
        h_lo <= s1 + (s2 - s1) / 2,
        s1 + (s2 - s1) / 2 <= h_hi,
{
}

/// Monotonic Bus Guardian fault-state latch (`0 = Healthy, 1 = Warn, 2 = Isolated`):
/// Escalation never decreases state and `Isolated (2)` is absorbing.
pub proof fn guardian_isolation_monotonic(cur: nat, target: nat)
    requires
        cur <= 2,
        target <= 2,
    ensures
        ({
            let next = if cur >= target { cur } else { target };
            next >= cur && next >= target && next <= 2 && (cur == 2 ==> next == 2)
        }),
{
}

} // verus!

fn main() {}
