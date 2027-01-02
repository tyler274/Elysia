//! Verus model invariants for `crates/core/sysv-ipc` (`DAB-3684`, `DAB-3680`).
//! Zero `admit()`, zero `assume()`, zero `external_body`.

use vstd::prelude::*;

verus! {

pub const MAX_SEM_SETS: usize = 128;
pub const MAX_SEMS_PER_SET: usize = 64;
pub const SEMVMX: i32 = 32_767;
pub const MAX_SHM_SEGS: usize = 128;

/// Pure model of one semaphore value transition preserving `0 <= val <= SEMVMX`.
pub open spec fn semop_next_valid(cur: int, delta: int) -> bool {
    0 <= cur + delta && cur + delta <= SEMVMX
}

/// Pure model of deferred `IPC_RMID` reclamation.
pub open spec fn shm_should_reclaim(marked_dest: bool, nattch: nat) -> bool {
    marked_dest && nattch == 0
}

pub proof fn lemma_semop_preserves_bounds(cur: int, delta: int)
    requires
        0 <= cur <= SEMVMX,
        semop_next_valid(cur, delta),
    ensures
        0 <= cur + delta <= SEMVMX,
{
}

pub proof fn lemma_shm_rmid_deferred_while_attached(nattch: nat)
    requires
        nattch > 0,
    ensures
        !shm_should_reclaim(true, nattch),
        shm_should_reclaim(true, 0),
{
}

pub proof fn lemma_sysv_bounds_positive()
    ensures
        MAX_SEM_SETS > 0,
        MAX_SEMS_PER_SET > 0,
        SEMVMX > 0,
        MAX_SHM_SEGS > 0,
{
}

} // verus!
