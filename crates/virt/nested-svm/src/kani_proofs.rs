//! Unconstrained (zero-assumption) bounded model checking proofs for `nested-svm`.

use vmm::{npt::NptPerm, vmcb::Vmcb};

use crate::shadow_asid::{
    NestedAsidPool, ShadowError, compose_2d_npt_perm, verify_vmcb02_isolation,
};

fn any_perm() -> NptPerm {
    NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    }
}

#[kani::proof]
fn kani_compose_2d_npt_perm_never_amplifies() {
    let l1 = any_perm();
    let l0 = any_perm();
    let eff = compose_2d_npt_perm(l1, l0);
    assert!(!eff.read || (l1.read && l0.read));
    assert!(!eff.write || (l1.write && l0.write));
    assert!(!eff.exec || (l1.exec && l0.exec));
    assert!(eff.is_wx_safe());
}

#[kani::proof]
fn kani_vmcb02_never_weakens_intercepts_or_asid() {
    let mut v01 = Vmcb::default();
    let mut v12 = Vmcb::default();
    let mut v02 = Vmcb::default();

    v01.control.intercept_misc1 = kani::any();
    v12.control.intercept_misc1 = kani::any();
    v02.control.intercept_misc1 = kani::any();
    v01.control.guest_asid = 1;
    v02.control.guest_asid = kani::any();
    v12.control.iopm_base_pa = 0;
    v12.control.msrpm_base_pa = 0;

    let res = verify_vmcb02_isolation(0, 16, &v01, &v12, &v02);
    let required = v01.control.intercept_misc1 | v12.control.intercept_misc1;
    if res.is_ok() {
        assert_eq!(v02.control.intercept_misc1 & required, required);
        assert!(v02.control.guest_asid >= 2 && v02.control.guest_asid < 16);
    }
}

#[kani::proof]
fn kani_asid_pool_disjoint_and_flushes_on_reuse() {
    let release_first: bool = kani::any();
    let mut pool = NestedAsidPool::<2>::new(4);
    let a = pool.allocate(kani::any(), kani::any()).unwrap();
    let b = pool.allocate(kani::any(), kani::any()).unwrap();
    assert_ne!(a.asid, b.asid);
    assert!(pool.invariants_hold());
    assert_eq!(pool.allocate(3, true), Err(ShadowError::AsidPoolExhausted));

    let victim = if release_first { a.asid } else { b.asid };
    let survivor = if release_first { b.asid } else { a.asid };
    let e0 = pool.flush_epoch();
    let e1 = pool.release_and_flush(victim).unwrap();
    assert!(e1 > e0);
    let c = pool.allocate(kani::any(), true).unwrap();
    assert_eq!(c.asid, victim);
    assert_ne!(c.asid, survivor);
    assert_eq!(c.flush_epoch, e1);
    assert!(pool.invariants_hold());
}
