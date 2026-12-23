//! Unconstrained bounded model-checking proofs for `elysian-hvci-gmet-proofs`.

use crate::hvci_gmet::gmet_2m::{ExecPriv, GmetHugepage2M, GmetSubpagePerm, check_gmet_fetch};
use crate::hvci_gmet::npt_disjoint::{FrameOwner, NptFrameTable, NptPerm, VtlId};

fn any_owner() -> FrameOwner {
    match kani::any::<u8>() % 6 {
        0 => FrameOwner::Free,
        1 => FrameOwner::L0Hypervisor,
        2 => FrameOwner::Vtl1Private,
        3 => FrameOwner::Vtl0Guest,
        4 => FrameOwner::BounceShared,
        _ => FrameOwner::Wiping,
    }
}

fn any_perm() -> NptPerm {
    NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    }
}

fn any_gmet_perm() -> GmetSubpagePerm {
    GmetSubpagePerm {
        read: kani::any(),
        write: kani::any(),
        exec_supervisor: kani::any(),
        exec_user: kani::any(),
    }
}

#[kani::proof]
fn kani_npt_vtl0_never_maps_private_or_rwx_when_sealed() {
    let owner = any_owner();
    let perm = any_perm();
    let mut tbl = NptFrameTable::<1>::new();
    if tbl.assign(0, owner).is_err() {
        return;
    }
    tbl.seal_wx().unwrap();
    let res = tbl.map(VtlId::Vtl0, 0, perm);
    if res.is_ok() {
        assert!(!owner.protected_from_vtl0());
        assert!(owner != FrameOwner::Free);
        assert!(perm.is_wx_safe());
        if owner == FrameOwner::BounceShared {
            assert!(!perm.exec);
        }
    }
    assert!(tbl.invariants_hold());
}

#[kani::proof]
fn kani_npt_reclaim_requires_wipe_before_free() {
    let mut tbl = NptFrameTable::<1>::new();
    tbl.assign(0, FrameOwner::Vtl1Private).unwrap();
    tbl.map(VtlId::Vtl1, 0, NptPerm::RX).unwrap();
    assert!(tbl.finish_wipe(0).is_err());
    tbl.begin_reclaim(0).unwrap();
    assert!(tbl.map(VtlId::Vtl0, 0, NptPerm::RO).is_err());
    assert!(tbl.map(VtlId::Vtl1, 0, NptPerm::RO).is_err());
    tbl.finish_wipe(0).unwrap();
    tbl.assign(0, FrameOwner::Vtl0Guest).unwrap();
    assert!(tbl.invariants_hold());
}

#[kani::proof]
fn kani_gmet_fetch_enforces_wx_and_mode_separation() {
    let perm = any_gmet_perm();
    let priv_mode = if kani::any() {
        ExecPriv::Supervisor
    } else {
        ExecPriv::User
    };
    let res = check_gmet_fetch(perm, priv_mode);
    if res.is_ok() {
        assert!(perm.is_wx_safe());
        assert!(perm.is_mode_separated());
        match priv_mode {
            ExecPriv::Supervisor => {
                assert!(perm.exec_supervisor && !perm.exec_user);
            }
            ExecPriv::User => {
                assert!(perm.exec_user && !perm.exec_supervisor);
            }
        }
    }
}

#[kani::proof]
fn kani_gmet_hugepage_coalesce_only_when_uniform() {
    let p0 = any_gmet_perm();
    let p1 = any_gmet_perm();
    let mut hp = GmetHugepage2M::<2>::new(GmetSubpagePerm::DATA_RW).unwrap();
    hp.split().unwrap();
    if hp.set_subpage(0, p0).is_ok() && hp.set_subpage(1, p1).is_ok() {
        let coal = hp.try_coalesce();
        assert_eq!(coal.is_ok(), p0 == p1);
    }
    assert!(hp.invariants_hold());
}
