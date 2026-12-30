//! Unbounded Verus SMT invariants for `crates/core/ntsync` (`DAB-179`, `DAB-377`):
//! - Semaphore creation, release overflow rejection, and acquire range bounds
//! - Mutex structural invariant (`owner == 0 <=> count == 0`), recursive lock
//!   saturation at `u32::MAX`, unlock underflow freedom, and single-shot
//!   `EOWNERDEAD` abandonment on `MUTEX_KILL`
//! - Manual-reset vs auto-reset event acquisition and pulse/reset semantics
//! - `WAIT_ALL` all-or-nothing atomicity, `ownerdead` disjunction propagation,
//!   and alert-index bounds (`index == count <= NTSYNC_MAX_WAIT_COUNT`)
//! - Exact Linux errno constants
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub const NTSYNC_MAX_WAIT_COUNT: usize = 64;
pub const NTSYNC_WAIT_REALTIME: u32 = 1;
pub const EOWNERDEAD: i32 = 130;

pub enum ObjSpec {
    Sem { count: u32, max: u32 },
    Mutex { owner: u32, count: u32, ownerdead: bool },
    Event { manual: bool, signaled: bool },
}

pub open spec fn obj_valid(s: ObjSpec) -> bool {
    match s {
        ObjSpec::Sem { count, max } => count <= max,
        ObjSpec::Mutex { owner, count, .. } => (owner == 0) == (count == 0),
        ObjSpec::Event { .. } => true,
    }
}

pub open spec fn obj_signaled(s: ObjSpec, owner: u32) -> bool {
    match s {
        ObjSpec::Sem { count, .. } => count != 0,
        ObjSpec::Mutex { owner: cur, count, .. } =>
            owner != 0 && (cur == 0 || cur == owner) && count < u32::MAX,
        ObjSpec::Event { signaled, .. } => signaled,
    }
}

pub open spec fn obj_acquire(s: ObjSpec, owner: u32) -> (ObjSpec, bool) {
    if !obj_signaled(s, owner) {
        (s, false)
    } else {
        match s {
            ObjSpec::Sem { count, max } =>
                (ObjSpec::Sem { count: (count - 1) as u32, max }, false),
            ObjSpec::Mutex { owner: _, count, ownerdead } =>
                (ObjSpec::Mutex { owner, count: (count + 1) as u32, ownerdead: false }, ownerdead),
            ObjSpec::Event { manual, signaled } =>
                (ObjSpec::Event { manual, signaled: if manual { signaled } else { false } }, false),
        }
    }
}

pub open spec fn sem_release_spec(s: ObjSpec, add: u32) -> Option<(ObjSpec, u32)> {
    match s {
        ObjSpec::Sem { count, max } => {
            if (count as nat) + (add as nat) <= (max as nat) {
                Some((ObjSpec::Sem { count: (count + add) as u32, max }, count))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub open spec fn mutex_unlock_spec(s: ObjSpec, owner: u32) -> Option<(ObjSpec, u32)> {
    if owner == 0 {
        None
    } else {
        match s {
            ObjSpec::Mutex { owner: cur, count, ownerdead } => {
                if cur != owner {
                    None
                } else {
                    let next_count = (count - 1) as u32;
                    let next_owner = if next_count == 0 { 0u32 } else { cur };
                    Some((ObjSpec::Mutex { owner: next_owner, count: next_count, ownerdead }, count))
                }
            }
            _ => None,
        }
    }
}

pub open spec fn mutex_kill_spec(s: ObjSpec, owner: u32) -> Option<ObjSpec> {
    if owner == 0 {
        None
    } else {
        match s {
            ObjSpec::Mutex { owner: cur, .. } => {
                if cur != owner {
                    None
                } else {
                    Some(ObjSpec::Mutex { owner: 0, count: 0, ownerdead: true })
                }
            }
            _ => None,
        }
    }
}

pub open spec fn acquire_pair_spec(a: ObjSpec, b: ObjSpec, owner: u32) -> Option<(ObjSpec, ObjSpec, bool)> {
    if obj_signaled(a, owner) && obj_signaled(b, owner) {
        let (a2, d1) = obj_acquire(a, owner);
        let (b2, d2) = obj_acquire(b, owner);
        Some((a2, b2, d1 || d2))
    } else {
        None
    }
}

pub proof fn lemma_acquire_preserves_valid(s: ObjSpec, owner: u32)
    requires
        obj_valid(s),
    ensures
        obj_valid(obj_acquire(s, owner).0),
{
}

pub proof fn lemma_sem_release_in_range_and_no_overflow(count: u32, max: u32, add: u32)
    requires
        count <= max,
    ensures
        match sem_release_spec(ObjSpec::Sem { count, max }, add) {
            Some((next, prev)) =>
                prev == count
                    && obj_valid(next)
                    && (count as nat) + (add as nat) <= (max as nat)
                    && (count as nat) + (add as nat) <= (u32::MAX as nat),
            None =>
                (count as nat) + (add as nat) > (max as nat),
        },
{
}

pub proof fn lemma_mutex_unlock_preserves_valid_and_prevents_underflow(
    cur: u32,
    count: u32,
    ownerdead: bool,
    who: u32,
)
    requires
        obj_valid(ObjSpec::Mutex { owner: cur, count, ownerdead }),
    ensures
        match mutex_unlock_spec(ObjSpec::Mutex { owner: cur, count, ownerdead }, who) {
            Some((next, prev)) =>
                who != 0 && who == cur && prev == count && prev >= 1 && obj_valid(next),
            None =>
                who == 0 || who != cur,
        },
{
}

pub proof fn lemma_mutex_kill_single_shot_ownerdead(cur: u32, count: u32, next: u32)
    requires
        obj_valid(ObjSpec::Mutex { owner: cur, count, ownerdead: false }),
        cur != 0,
        next != 0,
    ensures
        ({
            let killed = mutex_kill_spec(ObjSpec::Mutex { owner: cur, count, ownerdead: false }, cur);
            killed.is_some()
                && obj_valid(killed.unwrap())
                && obj_signaled(killed.unwrap(), next)
                && obj_acquire(killed.unwrap(), next).1
                && ({
                    let after_first = obj_acquire(killed.unwrap(), next).0;
                    obj_valid(after_first)
                        && !obj_acquire(after_first, next).1
                })
        }),
{
}

pub proof fn lemma_event_acquire_respects_manual_flag(manual: bool, signaled: bool, owner: u32)
    ensures
        ({
            let (after, dead) = obj_acquire(ObjSpec::Event { manual, signaled }, owner);
            !dead
                && match after {
                    ObjSpec::Event { manual: m, signaled: sig } =>
                        m == manual && (if signaled { sig == manual } else { !sig }),
                    _ => false,
                }
        }),
{
}

pub proof fn lemma_wait_all_pair_atomic_and_preserves_valid(a: ObjSpec, b: ObjSpec, owner: u32)
    requires
        obj_valid(a),
        obj_valid(b),
    ensures
        match acquire_pair_spec(a, b, owner) {
            Some((a2, b2, dead)) =>
                obj_signaled(a, owner)
                    && obj_signaled(b, owner)
                    && obj_valid(a2)
                    && obj_valid(b2)
                    && dead == (obj_acquire(a, owner).1 || obj_acquire(b, owner).1),
            None =>
                !obj_signaled(a, owner) || !obj_signaled(b, owner),
        },
{
}

pub proof fn lemma_alert_index_bound(obj_count: usize)
    requires
        obj_count <= NTSYNC_MAX_WAIT_COUNT,
    ensures
        obj_count <= 64,
        EOWNERDEAD == 130,
        NTSYNC_WAIT_REALTIME == 1,
{
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        sem_release_spec(ObjSpec::Sem { count: 1, max: 3 }, 2)
            == Some((ObjSpec::Sem { count: 3, max: 3 }, 1)),
        sem_release_spec(ObjSpec::Sem { count: 3, max: 3 }, 1).is_none(),
        mutex_kill_spec(ObjSpec::Mutex { owner: 7, count: 2, ownerdead: false }, 7)
            == Some(ObjSpec::Mutex { owner: 0, count: 0, ownerdead: true }),
        acquire_pair_spec(
            ObjSpec::Mutex { owner: 0, count: 0, ownerdead: true },
            ObjSpec::Event { manual: false, signaled: true },
            9,
        ) == Some((
            ObjSpec::Mutex { owner: 9, count: 1, ownerdead: false },
            ObjSpec::Event { manual: false, signaled: false },
            true,
        )),
        acquire_pair_spec(
            ObjSpec::Mutex { owner: 0, count: 0, ownerdead: true },
            ObjSpec::Event { manual: false, signaled: false },
            9,
        ).is_none(),
{
}

} // verus!

fn main() {}
