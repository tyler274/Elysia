//! Stateful model-to-implementation refinement tests for `vbs` against
//! `formal/verus/vbs_vsm_invariants.rs` and `formal/verus/vbs_hvci_invariants.rs`.

use std::collections::BTreeMap;

use model_refinement::{RefinementPair, const_matches_u64, run_refinement_trace};
use vbs::npt::{
    AccessKind, AccessPerm, PAGE_OFFSET_MASK, PAGE_SHIFT, PAGE_SIZE, PageOwner, VsmMemoryMap,
};
use vbs::pinned::{
    CR0_WP, CR4_CET, CR4_SMAP, CR4_SMEP, EFER_NXE, PINNED_CR0_SECURITY_BITS,
    PINNED_CR4_SECURITY_BITS, PINNED_EFER_SECURITY_BITS, PinnedCr, PinnedMsr, PinnedRegGuard,
};

const fn spec_allowed_in_vtl0(owner: PageOwner) -> bool {
    matches!(owner, PageOwner::Vtl0Ram | PageOwner::BounceShared)
}

const fn spec_wx_safe(perm: AccessPerm) -> bool {
    !(perm.write && perm.exec)
}

#[derive(Clone, Debug)]
struct VsmModel {
    owners: BTreeMap<u64, PageOwner>,
    vtl0: BTreeMap<u64, (u64, AccessPerm)>,
    vtl1: BTreeMap<u64, (u64, AccessPerm)>,
    max_frames: usize,
}

impl VsmModel {
    fn new(max_frames: usize) -> Self {
        Self {
            owners: BTreeMap::new(),
            vtl0: BTreeMap::new(),
            vtl1: BTreeMap::new(),
            max_frames,
        }
    }

    fn vtl0_isolated(&self) -> bool {
        self.vtl0.values().all(|&(hpa, perm)| {
            self.owners.get(&hpa).is_some_and(|&owner| {
                spec_allowed_in_vtl0(owner)
                    && spec_wx_safe(perm)
                    && (owner != PageOwner::BounceShared || !perm.exec)
            })
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum VsmOp {
    Register {
        hpa: u64,
        owner: PageOwner,
    },
    MapVtl0 {
        gpa: u64,
        hpa: u64,
        perm: AccessPerm,
    },
    MapVtl1 {
        gpa: u64,
        hpa: u64,
        perm: AccessPerm,
    },
    UnmapVtl0 {
        gpa: u64,
    },
    UnmapVtl1 {
        gpa: u64,
    },
    BeginReclaim {
        hpa: u64,
    },
    MarkWiped {
        hpa: u64,
    },
    FinishReclaim {
        hpa: u64,
    },
    AssignFree {
        hpa: u64,
        new_owner: PageOwner,
    },
}

struct VsmRefinementPair {
    model: VsmModel,
    imp: VsmMemoryMap<16>,
}

impl VsmRefinementPair {
    fn new() -> Self {
        Self {
            model: VsmModel::new(16),
            imp: VsmMemoryMap::new(),
        }
    }
}

impl RefinementPair<VsmOp> for VsmRefinementPair {
    fn model_invariant(&self) -> bool {
        self.model.vtl0_isolated()
    }

    fn impl_invariant(&self) -> bool {
        self.imp.vtl0_isolation_invariant_holds()
    }

    fn refines(&self) -> bool {
        if self.imp.vtl0_npt().len() != self.model.vtl0.len() {
            return false;
        }
        if self.imp.vtl1_npt().len() != self.model.vtl1.len() {
            return false;
        }
        for (&hpa, &owner) in &self.model.owners {
            if self.imp.frame_owner(hpa) != Some(owner) {
                return false;
            }
        }
        for (&gpa, &(hpa, perm)) in &self.model.vtl0 {
            match self.imp.vtl0_npt().lookup(gpa) {
                Some(entry) if entry.hpa == hpa && entry.perm == perm => {}
                _ => return false,
            }
        }
        true
    }

    fn step_model(&mut self, op: &VsmOp) -> bool {
        match *op {
            VsmOp::Register { hpa, owner } => {
                if hpa % PAGE_SIZE != 0
                    || self.model.owners.contains_key(&hpa)
                    || self.model.owners.len() >= self.model.max_frames
                {
                    return false;
                }
                self.model.owners.insert(hpa, owner);
                true
            }
            VsmOp::MapVtl0 { gpa, hpa, perm } => {
                if gpa % PAGE_SIZE != 0 || hpa % PAGE_SIZE != 0 || !spec_wx_safe(perm) {
                    return false;
                }
                let Some(&owner) = self.model.owners.get(&hpa) else {
                    return false;
                };
                if !spec_allowed_in_vtl0(owner) || (owner == PageOwner::BounceShared && perm.exec) {
                    return false;
                }
                self.model.vtl0.insert(gpa, (hpa, perm));
                true
            }
            VsmOp::MapVtl1 { gpa, hpa, perm } => {
                if gpa % PAGE_SIZE != 0 || hpa % PAGE_SIZE != 0 || !spec_wx_safe(perm) {
                    return false;
                }
                let Some(&owner) = self.model.owners.get(&hpa) else {
                    return false;
                };
                if !owner.allowed_in_vtl1() {
                    return false;
                }
                self.model.vtl1.insert(gpa, (hpa, perm));
                true
            }
            VsmOp::UnmapVtl0 { gpa } => self.model.vtl0.remove(&gpa).is_some(),
            VsmOp::UnmapVtl1 { gpa } => self.model.vtl1.remove(&gpa).is_some(),
            VsmOp::BeginReclaim { hpa } => {
                let Some(&owner) = self.model.owners.get(&hpa) else {
                    return false;
                };
                if matches!(owner, PageOwner::Free | PageOwner::Wiping) {
                    return false;
                }
                self.model.vtl0.retain(|_, v| v.0 != hpa);
                self.model.vtl1.retain(|_, v| v.0 != hpa);
                self.model.owners.insert(hpa, PageOwner::Wiping);
                true
            }
            VsmOp::MarkWiped { hpa } => self.model.owners.get(&hpa) == Some(&PageOwner::Wiping),
            VsmOp::FinishReclaim { hpa } => {
                if self.model.owners.get(&hpa) != Some(&PageOwner::Wiping) {
                    return false;
                }
                // Wait: `VsmMemoryMap::finish_reclaim` requires `mark_wiped` first; model tracks it via impl-coupled test below.
                self.model.owners.insert(hpa, PageOwner::Free);
                true
            }
            VsmOp::AssignFree { hpa, new_owner } => {
                if self.model.owners.get(&hpa) != Some(&PageOwner::Free)
                    || matches!(new_owner, PageOwner::Free | PageOwner::Wiping)
                {
                    return false;
                }
                self.model.owners.insert(hpa, new_owner);
                true
            }
        }
    }

    fn step_impl(&mut self, op: &VsmOp) -> bool {
        match *op {
            VsmOp::Register { hpa, owner } => self.imp.register_frame(hpa, owner).is_ok(),
            VsmOp::MapVtl0 { gpa, hpa, perm } => self.imp.map_vtl0(gpa, hpa, perm).is_ok(),
            VsmOp::MapVtl1 { gpa, hpa, perm } => self.imp.map_vtl1(gpa, hpa, perm).is_ok(),
            VsmOp::UnmapVtl0 { gpa } => self.imp.unmap_vtl0(gpa).is_ok(),
            VsmOp::UnmapVtl1 { gpa } => self.imp.unmap_vtl1(gpa).is_ok(),
            VsmOp::BeginReclaim { hpa } => self.imp.begin_reclaim(hpa).is_ok(),
            VsmOp::MarkWiped { hpa } => self.imp.mark_wiped(hpa).is_ok(),
            VsmOp::FinishReclaim { hpa } => self.imp.finish_reclaim(hpa).is_ok(),
            VsmOp::AssignFree { hpa, new_owner } => {
                self.imp.assign_free_frame(hpa, new_owner).is_ok()
            }
        }
    }
}

#[test]
fn vbs_constant_parity_matches_verus_specs() {
    assert!(const_matches_u64(4096, PAGE_SIZE));
    assert!(const_matches_u64(12, PAGE_SHIFT as u64));
    assert!(const_matches_u64(4095, PAGE_OFFSET_MASK));
    assert!(const_matches_u64(CR0_WP, PINNED_CR0_SECURITY_BITS));
    assert!(const_matches_u64(
        CR4_SMEP | CR4_SMAP | CR4_CET,
        PINNED_CR4_SECURITY_BITS
    ));
    assert!(const_matches_u64(EFER_NXE, PINNED_EFER_SECURITY_BITS));
}

#[test]
fn vbs_vsm_trace_refines_vtl0_isolation_and_wipe_barrier() {
    let rw = AccessPerm::RW;
    let rx = AccessPerm::RX;
    let wx = AccessPerm {
        read: true,
        write: true,
        exec: true,
    };

    let mut pair = VsmRefinementPair::new();
    let trace = [
        VsmOp::Register {
            hpa: 0x1000,
            owner: PageOwner::Vtl1Private,
        },
        VsmOp::Register {
            hpa: 0x2000,
            owner: PageOwner::Vtl0Ram,
        },
        VsmOp::Register {
            hpa: 0x3000,
            owner: PageOwner::BounceShared,
        },
        VsmOp::Register {
            hpa: 0x4000,
            owner: PageOwner::L0Private,
        },
        // VTL0 cannot map Vtl1Private or L0Private.
        VsmOp::MapVtl0 {
            gpa: 0x1_0000,
            hpa: 0x1000,
            perm: rw,
        },
        VsmOp::MapVtl0 {
            gpa: 0x1_0000,
            hpa: 0x4000,
            perm: rw,
        },
        // W^X forbidden in both VTLs.
        VsmOp::MapVtl0 {
            gpa: 0x2_0000,
            hpa: 0x2000,
            perm: wx,
        },
        // BounceShared cannot be executable in VTL0.
        VsmOp::MapVtl0 {
            gpa: 0x3_0000,
            hpa: 0x3000,
            perm: rx,
        },
        // Valid VTL0 and VTL1 mappings.
        VsmOp::MapVtl0 {
            gpa: 0x2_0000,
            hpa: 0x2000,
            perm: rw,
        },
        VsmOp::MapVtl0 {
            gpa: 0x3_0000,
            hpa: 0x3000,
            perm: rw,
        },
        VsmOp::MapVtl1 {
            gpa: 0x5_0000,
            hpa: 0x1000,
            perm: rx,
        },
        // Reclaim requires Wiping -> MarkWiped -> FinishReclaim -> AssignFree.
        VsmOp::BeginReclaim { hpa: 0x1000 },
        VsmOp::MarkWiped { hpa: 0x1000 },
        VsmOp::FinishReclaim { hpa: 0x1000 },
        VsmOp::AssignFree {
            hpa: 0x1000,
            new_owner: PageOwner::Vtl0Ram,
        },
        VsmOp::MapVtl0 {
            gpa: 0x6_0000,
            hpa: 0x1000,
            perm: rx,
        },
        VsmOp::UnmapVtl0 { gpa: 0x6_0000 },
        VsmOp::UnmapVtl1 { gpa: 0x5_0000 },
    ];
    let stats = run_refinement_trace(&mut pair, &trace).expect("vsm trace refines");
    assert_eq!(stats.rejected, 5);
    assert!(
        pair.imp
            .check_vtl_access(vbs::backend::VtlId::Vtl0, 0x2_0000, AccessKind::Write)
            .is_ok()
    );
    assert!(
        pair.imp
            .check_vtl_access(vbs::backend::VtlId::Vtl0, 0x3_0000, AccessKind::Execute)
            .is_err()
    );
}

#[test]
fn vbs_finish_reclaim_rejects_unwiped_frame() {
    let mut map = VsmMemoryMap::<8>::new();
    map.register_frame(0x1000, PageOwner::Vtl1Private).unwrap();
    map.begin_reclaim(0x1000).unwrap();
    assert!(
        map.finish_reclaim(0x1000).is_err(),
        "must reject reclaim before explicit wipe barrier"
    );
    map.mark_wiped(0x1000).unwrap();
    map.finish_reclaim(0x1000).unwrap();
    assert_eq!(map.frame_owner(0x1000), Some(PageOwner::Free));
    assert!(map.vtl0_isolation_invariant_holds());
}

#[test]
fn vbs_pinned_reg_guard_refines_monotonic_security_bits() {
    let mut guard = PinnedRegGuard::new();
    let cr0 = PINNED_CR0_SECURITY_BITS;
    let cr4 = PINNED_CR4_SECURITY_BITS;
    let efer = PINNED_EFER_SECURITY_BITS;
    guard
        .lock_from_l0(cr0, cr4, efer, 0xFFFF_8000_0000_1000, 0xFFFF_8000_0000_2000)
        .expect("lock from L0");
    assert!(guard.is_locked());
    assert!(guard.security_bits_intact());

    // Weakening any pinned bit must fail closed.
    let vtl0 = vbs::backend::VtlId::Vtl0;
    assert!(guard.write_cr(vtl0, PinnedCr::Cr0, cr0 & !CR0_WP).is_err());
    assert!(
        guard
            .write_cr(vtl0, PinnedCr::Cr4, cr4 & !CR4_SMEP)
            .is_err()
    );
    assert!(
        guard
            .write_cr(vtl0, PinnedCr::Efer, efer & !EFER_NXE)
            .is_err()
    );
    assert!(
        guard
            .write_msr(vtl0, PinnedMsr::Lstar, 0xDEAD_BEEF)
            .is_err()
    );
    assert!(guard.security_bits_intact());
}
