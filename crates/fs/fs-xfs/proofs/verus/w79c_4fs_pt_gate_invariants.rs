// Standalone Verus invariants for Wave 79 Track 79C (DAB-1399, DAB-1213):
// 4-filesystem Purple-Team crash-chaos, dm-flakey replay, replica fault
// containment, and monotonic conformance baseline ratcheting.
// Verify directly without --crate-type=lib. Zero escapes.

use vstd::prelude::*;

verus! {

pub spec const FOUR_FS_COUNT: nat = 4;
pub spec const PROFILE_COUNT: nat = 4;
pub spec const MATRIX_CELLS: nat = 16;

// Spec model of dm-flakey prefix cut replay:
// A replay cut index `cut` against a committed TXG boundary `committed`
// never exposes uncommitted writes beyond `committed`.
pub open spec fn effective_txg_after_cut(cut_writes: nat, total_writes: nat, committed_txg: nat, next_txg: nat) -> nat {
    if cut_writes >= total_writes && next_txg >= committed_txg {
        next_txg
    } else {
        committed_txg
    }
}

pub open spec fn raid_recoverable(faulted: nat, parity: nat, total: nat) -> bool {
    total > parity && faulted <= parity
}

pub open spec fn label_quorum_survives(corrupt_labels: nat, total_labels: nat) -> bool {
    corrupt_labels < total_labels
}

pub open spec fn ratchet_profile_ok(
    base_executed: bool,
    base_passed: nat,
    obs_executed: bool,
    obs_passed: nat,
    obs_failed: nat,
) -> bool {
    if obs_failed > 0 {
        false
    } else if base_executed {
        obs_executed && obs_passed >= base_passed
    } else {
        true
    }
}

pub open spec fn non_executed_honest(executed: bool, passed: nat, failed: nat) -> bool {
    if executed {
        failed == 0
    } else {
        passed == 0 && failed == 0
    }
}

pub proof fn proof_prefix_cut_never_exposes_uncommitted(
    cut: nat,
    total: nat,
    committed: nat,
    next: nat,
)
    requires
        cut < total,
        next > committed,
    ensures
        effective_txg_after_cut(cut, total, committed, next) == committed,
{
}

pub proof fn proof_full_replay_advances_to_next_txg(
    total: nat,
    committed: nat,
    next: nat,
)
    requires
        next >= committed,
    ensures
        effective_txg_after_cut(total, total, committed, next) == next,
{
}

pub proof fn proof_replay_txg_monotonic(
    cut: nat,
    total: nat,
    committed: nat,
    next: nat,
)
    requires
        next >= committed,
    ensures
        effective_txg_after_cut(cut, total, committed, next) >= committed,
        effective_txg_after_cut(cut, total, committed, next) <= next,
{
}

pub proof fn proof_raidz1_single_fault_survives()
    ensures
        raid_recoverable(1, 1, 3),
{
}

pub proof fn proof_raidz1_double_fault_fails_closed()
    ensures
        !raid_recoverable(2, 1, 3),
{
}

pub proof fn proof_raid_monotonic_in_faults(f1: nat, f2: nat, parity: nat, total: nat)
    requires
        f1 <= f2,
        raid_recoverable(f2, parity, total),
    ensures
        raid_recoverable(f1, parity, total),
{
}

pub proof fn proof_label_pair_damage_survives_l2_l3()
    ensures
        label_quorum_survives(2, 4),
{
}

pub proof fn proof_all_labels_damaged_fails_closed(total: nat)
    ensures
        !label_quorum_survives(total, total),
{
}

pub proof fn proof_ratchet_rejects_any_failure(
    base_exec: bool,
    base_pass: nat,
    obs_exec: bool,
    obs_pass: nat,
    obs_fail: nat,
)
    requires
        obs_fail > 0,
    ensures
        !ratchet_profile_ok(base_exec, base_pass, obs_exec, obs_pass, obs_fail),
{
}

pub proof fn proof_ratchet_rejects_pass_regression(base_pass: nat, obs_pass: nat)
    requires
        obs_pass < base_pass,
    ensures
        !ratchet_profile_ok(true, base_pass, true, obs_pass, 0),
{
}

pub proof fn proof_ratchet_rejects_executed_downgrade(base_pass: nat, obs_pass: nat)
    ensures
        !ratchet_profile_ok(true, base_pass, false, obs_pass, 0),
{
}

pub proof fn proof_ratchet_reflexive_for_passing(executed: bool, passed: nat)
    ensures
        ratchet_profile_ok(executed, passed, executed, passed, 0),
{
}

pub proof fn proof_non_executed_cannot_fabricate_pass(passed: nat, failed: nat)
    requires
        passed > 0,
    ensures
        !non_executed_honest(false, passed, failed),
{
}

pub proof fn proof_matrix_partition_covers_all_cells(slots: nat)
    requires
        slots >= 1 && slots <= MATRIX_CELLS,
    ensures
        FOUR_FS_COUNT * PROFILE_COUNT == MATRIX_CELLS,
        (MATRIX_CELLS / slots) * slots + (MATRIX_CELLS % slots) == MATRIX_CELLS,
{
    assert((MATRIX_CELLS / slots) * slots + (MATRIX_CELLS % slots) == MATRIX_CELLS)
        by (nonlinear_arith)
        requires slots >= 1 && slots <= MATRIX_CELLS;
}

} // verus!

fn main() {}
