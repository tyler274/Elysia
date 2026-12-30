use vstd::prelude::*;

verus! {

/// Lifecycle state mirroring `dmabuf_nvme::p2p_fsm::DmaBufIoState`.
#[derive(PartialEq, Eq)]
pub enum SpecIoState {
    Unmapped,
    Mapped,
    Invalidating,
    Dead,
}

/// Abstract P2P mapping context mirroring `dmabuf_nvme::p2p_fsm::DmaBufIoCtx`.
pub struct SpecCtx {
    pub state: SpecIoState,
    pub has_map: bool,
    pub refs: nat,
    pub unmap_count: nat,
}

pub open spec fn ctx_inv(c: SpecCtx) -> bool {
    match c.state {
        SpecIoState::Unmapped => !c.has_map && c.refs == 0,
        SpecIoState::Mapped => c.has_map,
        SpecIoState::Invalidating => c.has_map && c.refs > 0,
        SpecIoState::Dead => (c.has_map ==> c.refs > 0) && (!c.has_map ==> c.refs == 0),
    }
}

pub open spec fn step_create_map(c: SpecCtx) -> SpecCtx {
    if c.state == SpecIoState::Unmapped {
        SpecCtx { state: SpecIoState::Mapped, has_map: true, refs: 0, unmap_count: c.unmap_count }
    } else {
        c
    }
}

pub open spec fn step_acquire(c: SpecCtx) -> SpecCtx {
    if c.state == SpecIoState::Mapped {
        SpecCtx { state: c.state, has_map: c.has_map, refs: c.refs + 1, unmap_count: c.unmap_count }
    } else {
        c
    }
}

pub open spec fn step_invalidate(c: SpecCtx) -> SpecCtx {
    if c.state == SpecIoState::Mapped {
        if c.refs == 0 {
            SpecCtx { state: SpecIoState::Unmapped, has_map: false, refs: 0, unmap_count: c.unmap_count + 1 }
        } else {
            SpecCtx { state: SpecIoState::Invalidating, has_map: true, refs: c.refs, unmap_count: c.unmap_count }
        }
    } else {
        c
    }
}

pub open spec fn step_release(c: SpecCtx) -> SpecCtx {
    if c.has_map && c.refs > 0 {
        let nr: nat = (c.refs - 1) as nat;
        if nr == 0 && c.state == SpecIoState::Invalidating {
            SpecCtx { state: SpecIoState::Unmapped, has_map: false, refs: 0, unmap_count: c.unmap_count + 1 }
        } else if nr == 0 && c.state == SpecIoState::Dead {
            SpecCtx { state: SpecIoState::Dead, has_map: false, refs: 0, unmap_count: c.unmap_count + 1 }
        } else {
            SpecCtx { state: c.state, has_map: c.has_map, refs: nr, unmap_count: c.unmap_count }
        }
    } else {
        c
    }
}

pub open spec fn step_kill(c: SpecCtx) -> SpecCtx {
    if c.has_map && c.refs == 0 {
        SpecCtx { state: SpecIoState::Dead, has_map: false, refs: 0, unmap_count: c.unmap_count + 1 }
    } else {
        SpecCtx { state: SpecIoState::Dead, has_map: c.has_map, refs: c.refs, unmap_count: c.unmap_count }
    }
}

/// Proves every FSM transition preserves `ctx_inv` (no unmap while `refs > 0`).
pub proof fn lemma_fsm_preserves_invariant(c: SpecCtx)
    requires ctx_inv(c),
    ensures
        ctx_inv(step_create_map(c)),
        ctx_inv(step_acquire(c)),
        ctx_inv(step_invalidate(c)),
        ctx_inv(step_release(c)),
        ctx_inv(step_kill(c)),
{
}

/// Proves `Dead` is terminal: neither `create_map` nor `acquire` resurrects it.
pub proof fn lemma_dead_is_terminal(c: SpecCtx)
    requires
        ctx_inv(c),
        c.state == SpecIoState::Dead,
    ensures
        step_create_map(c) == c,
        step_acquire(c) == c,
        step_invalidate(c) == c,
        step_release(c).state == SpecIoState::Dead,
        step_kill(c).state == SpecIoState::Dead,
{
}

/// Proves `Invalidating` blocks new acquisitions and never resurrects to `Mapped`.
pub proof fn lemma_invalidating_blocks_acquire(c: SpecCtx)
    requires
        ctx_inv(c),
        c.state == SpecIoState::Invalidating,
    ensures
        step_acquire(c) == c,
        step_create_map(c) == c,
        step_release(c).state != SpecIoState::Mapped,
{
}

/// Proves AMD-Vi / ACS fail-closed decision rule.
pub open spec fn allow_direct_p2p(
    iommu_present: bool,
    passthrough: bool,
    dma_remapping: bool,
    fault_quarantined: bool,
    acs_present: bool,
) -> bool {
    iommu_present && !passthrough && dma_remapping && !fault_quarantined && acs_present
}

pub proof fn lemma_iommu_fail_closed(
    iommu_present: bool,
    passthrough: bool,
    dma_remapping: bool,
    fault_quarantined: bool,
    acs_present: bool,
)
    ensures
        (!iommu_present || passthrough || !dma_remapping || fault_quarantined || !acs_present)
            ==> !allow_direct_p2p(iommu_present, passthrough, dma_remapping, fault_quarantined, acs_present),
{
}

/// Proves container VRAM quota conservation across checked charge and release.
pub open spec fn vram_charge(used: nat, quota: nat, bytes: nat) -> Option<nat> {
    if bytes > 0 && used + bytes <= quota {
        Some(used + bytes)
    } else {
        None
    }
}

pub open spec fn vram_release(used: nat, bytes: nat) -> Option<nat> {
    if bytes <= used {
        Some((used - bytes) as nat)
    } else {
        None
    }
}

pub proof fn lemma_vram_quota_conserved(used: nat, quota: nat, bytes: nat)
    requires used <= quota,
    ensures
        match vram_charge(used, quota, bytes) {
            Some(next) => next <= quota && vram_release(next, bytes) == Some(used),
            None => true,
        },
        match vram_release(used, bytes) {
            Some(prev) => prev <= quota,
            None => true,
        },
{
}

/// Proves invalidating an unreferenced map immediately unmaps and increments
/// `unmap_count` exactly once.
pub proof fn lemma_unreferenced_invalidate_unmaps_once(c: SpecCtx)
    requires
        ctx_inv(c),
        c.state == SpecIoState::Mapped,
        c.refs == 0,
    ensures
        step_invalidate(c).state == SpecIoState::Unmapped,
        !step_invalidate(c).has_map,
        step_invalidate(c).unmap_count == c.unmap_count + 1,
{
}

fn main() {}

} // verus!
