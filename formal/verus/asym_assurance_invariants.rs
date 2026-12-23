use vstd::prelude::*;

verus! {

pub open spec fn rt_eligible(core_rt_isolated: bool, task_hard_rt: bool) -> bool {
    core_rt_isolated == task_hard_rt
}

/// Unbounded `forall N`: every eligible core in an arbitrary topology sequence
/// strictly respects Hard-RT isolation partitioning.
pub proof fn lemma_rt_isolation_all_cores(
    isolated_flags: Seq<bool>,
    task_hard_rt: bool,
    idx: int,
)
    requires
        0 <= idx < isolated_flags.len(),
        rt_eligible(isolated_flags[idx], task_hard_rt),
    ensures
        !task_hard_rt ==> !isolated_flags[idx],
        task_hard_rt ==> isolated_flags[idx],
{
}

/// Fail-closed fixed-OPP DVFS gate on Hard-RT isolated cores.
pub open spec fn allow_dvfs(rt_isolated: bool, fixed_opp_mhz: nat, requested_mhz: nat) -> bool {
    !(rt_isolated && fixed_opp_mhz > 0 && requested_mhz != fixed_opp_mhz)
}

pub proof fn lemma_fixed_opp_denies_dvfs_change(
    fixed_opp_mhz: nat,
    requested_mhz: nat,
)
    requires
        fixed_opp_mhz > 0,
        requested_mhz != fixed_opp_mhz,
    ensures
        !allow_dvfs(true, fixed_opp_mhz, requested_mhz),
        allow_dvfs(true, fixed_opp_mhz, fixed_opp_mhz),
{
}

/// Abstract unified assurance ratchet metrics.
pub struct SpecAssuranceMetrics {
    pub verus_proof_fns: nat,
    pub verus_escapes: nat,
    pub kani_harnesses: nat,
    pub kani_assumes: nat,
    pub loom_tests: nat,
    pub miri_tests: nat,
    pub lean_theorems: nat,
    pub forbid_loc_permille: nat,
}

pub open spec fn ratchet_ok(base: SpecAssuranceMetrics, cur: SpecAssuranceMetrics) -> bool {
    cur.verus_proof_fns >= base.verus_proof_fns
        && cur.verus_escapes <= base.verus_escapes
        && cur.kani_harnesses >= base.kani_harnesses
        && cur.kani_assumes <= base.kani_assumes
        && cur.loom_tests >= base.loom_tests
        && cur.miri_tests >= base.miri_tests
        && cur.lean_theorems >= base.lean_theorems
        && cur.forbid_loc_permille >= base.forbid_loc_permille
}

/// Proof: ratchet acceptance is reflexive and transitive (strict monotonic preorder).
pub proof fn lemma_ratchet_preorder(
    a: SpecAssuranceMetrics,
    b: SpecAssuranceMetrics,
    c: SpecAssuranceMetrics,
)
    requires
        ratchet_ok(a, b),
        ratchet_ok(b, c),
    ensures
        ratchet_ok(a, a),
        ratchet_ok(a, c),
{
}

/// Abstract cross-CCD migration slot mirroring `elysian_asym_assurance::migration::CrossCcdSlot`.
pub struct SpecSlot {
    pub task_id: nat,
    pub cluster: nat,
    pub epoch: nat,
    pub rt_locked: bool,
}

pub open spec fn step_migrate(s: SpecSlot, target_cluster: nat) -> SpecSlot {
    if !s.rt_locked && s.task_id != 0 {
        SpecSlot {
            task_id: s.task_id,
            cluster: target_cluster,
            epoch: s.epoch + 1,
            rt_locked: false,
        }
    } else {
        s
    }
}

/// Proof: migration preserves task identity, strictly advances epoch when it moves,
/// and is a strict no-op when `rt_locked` is true.
pub proof fn lemma_migration_preserves_owner_and_rt_lock(s: SpecSlot, target_cluster: nat)
    ensures
        step_migrate(s, target_cluster).task_id == s.task_id,
        step_migrate(s, target_cluster).epoch >= s.epoch,
        s.rt_locked ==> step_migrate(s, target_cluster) == s,
        (!s.rt_locked && s.task_id != 0) ==> step_migrate(s, target_cluster).epoch == s.epoch + 1,
{
}

/// Non-vacuity witness covering RT isolation, DVFS denial, ratchet acceptance, and migration.
pub proof fn lemma_asym_assurance_non_vacuous()
    ensures
        rt_eligible(false, false),
        rt_eligible(true, true),
        !allow_dvfs(true, 4800, 3200),
        ratchet_ok(
            SpecAssuranceMetrics {
                verus_proof_fns: 100,
                verus_escapes: 0,
                kani_harnesses: 200,
                kani_assumes: 0,
                loom_tests: 20,
                miri_tests: 300,
                lean_theorems: 50,
                forbid_loc_permille: 720,
            },
            SpecAssuranceMetrics {
                verus_proof_fns: 105,
                verus_escapes: 0,
                kani_harnesses: 204,
                kani_assumes: 0,
                loom_tests: 22,
                miri_tests: 305,
                lean_theorems: 50,
                forbid_loc_permille: 728,
            },
        ),
        step_migrate(SpecSlot { task_id: 42, cluster: 0, epoch: 1, rt_locked: false }, 1).epoch
            == 2,
{
}

} // verus!

fn main() {}
