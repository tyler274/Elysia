use vstd::prelude::*;

verus! {

/// Resources involved in memory reclaim and Swap-on-ZFS direct bypass (`DAB-754`, `DAB-759`).
#[derive(PartialEq, Eq)]
pub enum SwapResource {
    VdevDirectIo,
    SwapMempool,
    SwapBypass,
    Reclaim,
    ArcLock,
    TxgSyncLock,
    HeapAlloc,
    ZilLock,
}

/// Strict finite rank for the deadlock-free bypass path; `None` for forbidden re-entrant locks.
pub open spec fn bypass_rank(r: SwapResource) -> Option<nat> {
    match r {
        SwapResource::Reclaim => Some(3nat),
        SwapResource::SwapBypass => Some(2nat),
        SwapResource::SwapMempool => Some(1nat),
        SwapResource::VdevDirectIo => Some(0nat),
        SwapResource::ArcLock => None,
        SwapResource::TxgSyncLock => None,
        SwapResource::HeapAlloc => None,
        SwapResource::ZilLock => None,
    }
}

/// Allowed wait-for edges on Elysia's direct swap bypass path.
pub open spec fn bypass_edge(a: SwapResource, b: SwapResource) -> bool {
    (a == SwapResource::Reclaim && b == SwapResource::SwapBypass)
        || (a == SwapResource::SwapBypass && b == SwapResource::SwapMempool)
        || (a == SwapResource::SwapMempool && b == SwapResource::VdevDirectIo)
}

/// True for resources that can re-enter memory reclaim and must stay excluded from swap bypass.
pub open spec fn is_forbidden_reentrant(r: SwapResource) -> bool {
    match r {
        SwapResource::ArcLock
        | SwapResource::TxgSyncLock
        | SwapResource::HeapAlloc
        | SwapResource::ZilLock => true,
        _ => false,
    }
}

/// Every allowed bypass edge strictly decreases lock rank and excludes ARC/TXG/Heap/ZIL.
pub proof fn lemma_bypass_edge_strict_and_non_reentrant(a: SwapResource, b: SwapResource)
    requires
        bypass_edge(a, b),
    ensures
        bypass_rank(a).is_some(),
        bypass_rank(b).is_some(),
        bypass_rank(b).unwrap() < bypass_rank(a).unwrap(),
        !is_forbidden_reentrant(a),
        !is_forbidden_reentrant(b),
{
}

/// Unbounded `forall N`-hop path rank decrease proving strict acyclicity of the bypass DAG.
pub proof fn lemma_bypass_path_acyclic(path: Seq<SwapResource>)
    requires
        path.len() >= 2,
        forall|i: int| 0 <= i < path.len() - 1 ==> bypass_edge(#[trigger] path[i], path[i + 1]),
    ensures
        bypass_rank(path[0]).is_some(),
        bypass_rank(path[path.len() - 1]).is_some(),
        bypass_rank(path[path.len() - 1]).unwrap() < bypass_rank(path[0]).unwrap(),
        path[0] != path[path.len() - 1],
    decreases path.len(),
{
    if path.len() == 2 {
        lemma_bypass_edge_strict_and_non_reentrant(path[0], path[1]);
    } else {
        let tail = path.subrange(1, path.len() as int);
        assert forall|i: int| 0 <= i < tail.len() - 1 implies bypass_edge(#[trigger] tail[i], tail[i + 1]) by {
            assert(tail[i] == path[i + 1]);
            assert(tail[i + 1] == path[i + 2]);
        }
        lemma_bypass_path_acyclic(tail);
        lemma_bypass_edge_strict_and_non_reentrant(path[0], path[1]);
    }
}

/// Abstract `PF_MEMALLOC` reserve and swap-slot conservation model (unbounded capacity `cap`).
pub struct SpecReserveState {
    pub cap: nat,
    pub available: nat,
    pub inflight: nat,
    pub free_pages: nat,
    pub pages_written: nat,
    pub pages_faulted_in: nat,
    pub oom_bursts_served: nat,
}

pub open spec fn reserve_inv(s: SpecReserveState) -> bool {
    s.available + s.inflight == s.cap
}

pub open spec fn step_acquire_reserve(s: SpecReserveState) -> SpecReserveState {
    if s.available > 0 {
        SpecReserveState {
            cap: s.cap,
            available: (s.available - 1) as nat,
            inflight: s.inflight + 1,
            free_pages: s.free_pages,
            pages_written: s.pages_written,
            pages_faulted_in: s.pages_faulted_in,
            oom_bursts_served: if s.free_pages == 0 {
                s.oom_bursts_served + 1
            } else {
                s.oom_bursts_served
            },
        }
    } else {
        s
    }
}

pub open spec fn step_release_reserve(s: SpecReserveState, is_writeback: bool) -> SpecReserveState {
    if s.inflight > 0 {
        SpecReserveState {
            cap: s.cap,
            available: s.available + 1,
            inflight: (s.inflight - 1) as nat,
            free_pages: s.free_pages,
            pages_written: if is_writeback { s.pages_written + 1 } else { s.pages_written },
            pages_faulted_in: if !is_writeback {
                s.pages_faulted_in + 1
            } else {
                s.pages_faulted_in
            },
            oom_bursts_served: s.oom_bursts_served,
        }
    } else {
        s
    }
}

/// Unbounded page-slot and `PF_MEMALLOC` reserve conservation across acquire/release.
pub proof fn lemma_reserve_slot_conservation(s: SpecReserveState, is_writeback: bool)
    requires
        reserve_inv(s),
    ensures
        reserve_inv(step_acquire_reserve(s)),
        reserve_inv(step_release_reserve(s, is_writeback)),
        step_acquire_reserve(s).available <= s.cap,
        step_release_reserve(s, is_writeback).available <= s.cap,
        (s.available == 0) ==> step_acquire_reserve(s) == s,
{
}

/// Pinned-extent guard rejecting mutating administrative ops whenever `pin_count > 0`.
pub open spec fn allow_admin_op(pin_count: nat) -> bool {
    pin_count == 0
}

pub proof fn lemma_pinned_extent_blocks_admin_and_unpinned_allows(pin_count: nat)
    ensures
        pin_count > 0 ==> !allow_admin_op(pin_count),
        allow_admin_op(0nat),
{
}

/// Non-vacuity witness: a full 3-hop bypass path exists and reserve conservation holds at `cap = 4`.
pub proof fn lemma_swap_zfs_non_vacuous()
    ensures
        bypass_edge(SwapResource::Reclaim, SwapResource::SwapBypass),
        bypass_edge(SwapResource::SwapBypass, SwapResource::SwapMempool),
        bypass_edge(SwapResource::SwapMempool, SwapResource::VdevDirectIo),
        is_forbidden_reentrant(SwapResource::ArcLock),
        is_forbidden_reentrant(SwapResource::TxgSyncLock),
        reserve_inv(SpecReserveState {
            cap: 4,
            available: 4,
            inflight: 0,
            free_pages: 0,
            pages_written: 0,
            pages_faulted_in: 0,
            oom_bursts_served: 0,
        }),
{
    let s0 = SpecReserveState {
        cap: 4,
        available: 4,
        inflight: 0,
        free_pages: 0,
        pages_written: 0,
        pages_faulted_in: 0,
        oom_bursts_served: 0,
    };
    let s1 = step_acquire_reserve(s0);
    assert(s1.available == 3 && s1.inflight == 1 && s1.oom_bursts_served == 1);
    let s2 = step_release_reserve(s1, true);
    assert(s2.available == 4 && s2.inflight == 0 && s2.pages_written == 1);
}

} // verus!

fn main() {}
