// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT
//
// Unbounded Verus SMT proofs for `ftmr::lockstep` and `ftmr::reintegration`
// (`DAB-283`, `DAB-274`). Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub spec const MAX_STAGGER_CYCLES: nat = 4;
pub spec const MAX_MISMATCH_THRESHOLD: nat = 8;
pub spec const MAX_REINTEGRATION_LIMIT: nat = 16;

/// Lockstep mode constants matching `ftmr::lockstep::LockstepMode`.
pub spec const MODE_LOCKSTEP: nat = 0;
pub spec const MODE_SPLIT: nat = 1;
pub spec const MODE_FAULT_LATCHED: nat = 2;

/// Lifecycle ordinals matching `ftmr::reintegration::ReplicaLifecycle`.
pub spec const PHASE_HEALTHY: nat = 0;
pub spec const PHASE_SUSPECT: nat = 1;
pub spec const PHASE_ISOLATED: nat = 2;
pub spec const PHASE_SCRUBBING: nat = 3;
pub spec const PHASE_RESYNCING: nat = 4;
pub spec const PHASE_REINTEGRATING: nat = 5;
pub spec const PHASE_PERMANENT_FAIL: nat = 6;

pub open spec fn lockstep_step(
    mode: nat,
    consecutive: nat,
    max_mismatch: nat,
    match_sig: bool,
) -> (nat, nat) {
    if mode == MODE_FAULT_LATCHED {
        (MODE_FAULT_LATCHED, consecutive)
    } else if mode != MODE_LOCKSTEP {
        (mode, consecutive)
    } else if match_sig {
        (MODE_LOCKSTEP, 0)
    } else {
        let next = consecutive + 1;
        if next >= max_mismatch {
            (MODE_FAULT_LATCHED, next)
        } else {
            (MODE_LOCKSTEP, next)
        }
    }
}

/// Absorbing safety property: once `FaultLatched`, no cycle can re-enable actuation.
pub proof fn lemma_lockstep_fault_latched_absorbing(
    consecutive: nat,
    max_mismatch: nat,
    match_sig: bool,
)
    ensures
        lockstep_step(MODE_FAULT_LATCHED, consecutive, max_mismatch, match_sig).0 == MODE_FAULT_LATCHED,
{
}

/// Mismatch bound: any `max_mismatch` consecutive mismatches reach `FaultLatched`.
pub proof fn lemma_lockstep_mismatch_trips(
    consecutive: nat,
    max_mismatch: nat,
)
    requires
        1 <= max_mismatch <= MAX_MISMATCH_THRESHOLD,
        consecutive + 1 >= max_mismatch,
    ensures
        lockstep_step(MODE_LOCKSTEP, consecutive, max_mismatch, false).0 == MODE_FAULT_LATCHED,
{
}

pub open spec fn watchdog_accepts(
    last_us: nat,
    now_us: nat,
    min_us: nat,
    max_us: nat,
    token_ok: bool,
) -> bool {
    now_us >= last_us
        && (now_us - last_us) >= min_us
        && (now_us - last_us) <= max_us
        && token_ok
}

/// Early kicks, late timeouts, non-monotonic timestamps, and bad tokens are rejected.
pub proof fn lemma_watchdog_window_sound(
    last_us: nat,
    now_us: nat,
    min_us: nat,
    max_us: nat,
    token_ok: bool,
)
    requires
        min_us < max_us,
    ensures
        watchdog_accepts(last_us, now_us, min_us, max_us, token_ok)
            ==> (now_us >= last_us && min_us <= now_us - last_us <= max_us && token_ok),
        !token_ok ==> !watchdog_accepts(last_us, now_us, min_us, max_us, token_ok),
{
}

pub open spec fn dissimilar_ok(c0: nat, i0: nat, c1: nat, i1: nat) -> bool {
    c0 != c1 && i0 != i1
}

/// Homogeneous compiler or ISA pairs are strictly rejected.
pub proof fn lemma_dissimilar_rejects_homogeneity(c0: nat, i0: nat, c1: nat, i1: nat)
    ensures
        (c0 == c1 || i0 == i1) ==> !dissimilar_ok(c0, i0, c1, i1),
{
}

pub open spec fn can_isolate_to_reintegrate(reint_count: nat, max_reint: nat) -> bool {
    reint_count < max_reint
}

pub open spec fn isolate_next_phase(phase: nat, reint_count: nat, max_reint: nat) -> nat {
    if phase == PHASE_PERMANENT_FAIL || !can_isolate_to_reintegrate(reint_count, max_reint) {
        PHASE_PERMANENT_FAIL
    } else {
        PHASE_ISOLATED
    }
}

/// Reintegration cap guarantees absorbing `PermanentFail` once budget is exhausted.
pub proof fn lemma_reintegration_budget_caps_recovery(
    phase: nat,
    reint_count: nat,
    max_reint: nat,
)
    requires
        1 <= max_reint <= MAX_REINTEGRATION_LIMIT,
        reint_count >= max_reint,
    ensures
        isolate_next_phase(phase, reint_count, max_reint) == PHASE_PERMANENT_FAIL,
{
}

/// Only `Healthy` replicas are voting-eligible; all recovery phases are excluded.
pub open spec fn voting_eligible(phase: nat) -> bool {
    phase == PHASE_HEALTHY
}

pub proof fn lemma_recovery_phases_excluded_from_voting(phase: nat)
    requires
        phase != PHASE_HEALTHY,
    ensures
        !voting_eligible(phase),
{
}

fn main() {}

} // verus!
