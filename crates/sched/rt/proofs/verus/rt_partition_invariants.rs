use vstd::prelude::*;

verus! {

pub spec const CBS_BANDWIDTH_SCALE: nat = 1_000_000;

pub struct SpecWindow {
    pub partition_id: nat,
    pub start_ns: nat,
    pub end_ns: nat,
}

pub open spec fn spec_window_valid(w: SpecWindow, major_frame_ns: nat) -> bool {
    w.start_ns < w.end_ns && w.end_ns <= major_frame_ns
}

pub open spec fn spec_schedule_monotonic(windows: Seq<SpecWindow>, major_frame_ns: nat) -> bool {
    major_frame_ns > 0
        && (forall|i: int| 0 <= i < windows.len() ==> spec_window_valid(windows[i], major_frame_ns))
        && (forall|i: int, j: int|
            0 <= i < j < windows.len() ==> windows[i].end_ns <= windows[j].start_ns)
}

pub proof fn lemma_monotonic_schedule_is_disjoint(
    windows: Seq<SpecWindow>,
    major_frame_ns: nat,
    i: int,
    j: int,
    t: nat,
)
    requires
        spec_schedule_monotonic(windows, major_frame_ns),
        0 <= i < j < windows.len(),
        windows[i].start_ns <= t && t < windows[i].end_ns,
    ensures
        !(windows[j].start_ns <= t && t < windows[j].end_ns),
{
    assert(windows[i].end_ns <= windows[j].start_ns);
}

pub open spec fn spec_ceil_div(num: nat, den: nat) -> nat {
    if den == 0 {
        0
    } else {
        ((num + den - 1) as nat) / den
    }
}

/// Soundness of integer CBS admission control:
/// if `ceil(r1 * S / p1) + ceil(r2 * S / p2) <= max_ppm`, then exact cross-multiplication
/// `(r1 * p2 + r2 * p1) * S <= max_ppm * p1 * p2` holds with zero rounding underflow.
pub proof fn lemma_cbs_ceil_admission_implies_exact_bound(
    r1: nat,
    p1: nat,
    r2: nat,
    p2: nat,
    max_ppm: nat,
)
    requires
        p1 > 0,
        p2 > 0,
        max_ppm <= CBS_BANDWIDTH_SCALE,
        spec_ceil_div(r1 * CBS_BANDWIDTH_SCALE, p1) + spec_ceil_div(r2 * CBS_BANDWIDTH_SCALE, p2) <= max_ppm,
    ensures
        (r1 * p2 + r2 * p1) * CBS_BANDWIDTH_SCALE <= max_ppm * p1 * p2,
{
    let c1 = spec_ceil_div(r1 * CBS_BANDWIDTH_SCALE, p1);
    let c2 = spec_ceil_div(r2 * CBS_BANDWIDTH_SCALE, p2);
    assert(r1 * CBS_BANDWIDTH_SCALE <= c1 * p1) by (nonlinear_arith)
        requires
            p1 > 0,
            c1 == ((r1 * CBS_BANDWIDTH_SCALE + p1 - 1) as nat) / p1,
    ;
    assert(r2 * CBS_BANDWIDTH_SCALE <= c2 * p2) by (nonlinear_arith)
        requires
            p2 > 0,
            c2 == ((r2 * CBS_BANDWIDTH_SCALE + p2 - 1) as nat) / p2,
    ;
    assert((r1 * p2 + r2 * p1) * CBS_BANDWIDTH_SCALE <= (c1 + c2) * p1 * p2) by (nonlinear_arith)
        requires
            r1 * CBS_BANDWIDTH_SCALE <= c1 * p1,
            r2 * CBS_BANDWIDTH_SCALE <= c2 * p2,
            p1 > 0,
            p2 > 0,
    ;
    assert((c1 + c2) * p1 * p2 <= max_ppm * p1 * p2) by (nonlinear_arith)
        requires
            c1 + c2 <= max_ppm,
            p1 > 0,
            p2 > 0,
    ;
}

pub open spec fn spec_fault_step_quarantined(
    quarantined: bool,
    recoveries_in_window: nat,
    max_recoveries: nat,
    kill_on_fault: bool,
) -> bool {
    quarantined || kill_on_fault || recoveries_in_window >= max_recoveries
}

pub proof fn lemma_quarantine_latch_is_monotone(
    quarantined: bool,
    recoveries_in_window: nat,
    max_recoveries: nat,
    kill_on_fault: bool,
)
    requires
        quarantined,
    ensures
        spec_fault_step_quarantined(
            quarantined,
            recoveries_in_window,
            max_recoveries,
            kill_on_fault,
        ),
{
}

pub proof fn lemma_fault_loop_escalates_to_quarantine(
    recoveries_in_window: nat,
    max_recoveries: nat,
)
    requires
        recoveries_in_window >= max_recoveries,
    ensures
        spec_fault_step_quarantined(false, recoveries_in_window, max_recoveries, false),
{
}

} // verus!
