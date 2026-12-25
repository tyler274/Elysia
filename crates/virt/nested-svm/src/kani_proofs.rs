//! Unconstrained (zero-assumption) bounded model checking proofs for `nested-svm`.

use vmm::{npt::NptPerm, vmcb::Vmcb};

use crate::shadow_asid::{
    MAX_NESTED_DEPTH, NestedAsidPool, ShadowError, compose_2d_npt_perm, validate_nested_depth,
    validate_npt_frame_disjointness, verify_vmcb02_isolation,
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
    let iopm12: u64 = kani::any();
    let iopm02: u64 = kani::any();
    let msrpm12: u64 = kani::any();
    let msrpm02: u64 = kani::any();
    v12.control.iopm_base_pa = iopm12;
    v02.control.iopm_base_pa = iopm02;
    v12.control.msrpm_base_pa = msrpm12;
    v02.control.msrpm_base_pa = msrpm02;

    let res = verify_vmcb02_isolation(0, 16, &v01, &v12, &v02);
    let required = v01.control.intercept_misc1 | v12.control.intercept_misc1;
    if res.is_ok() {
        assert_eq!(v02.control.intercept_misc1 & required, required);
        assert!(v02.control.guest_asid >= 2 && v02.control.guest_asid < 16);
        if iopm12 != 0 && iopm02 != 0 {
            let e12 = iopm12
                .checked_add(crate::shadow_asid::IOPM_SIZE_BYTES)
                .unwrap();
            let e02 = iopm02
                .checked_add(crate::shadow_asid::IOPM_SIZE_BYTES)
                .unwrap();
            assert!(e02 <= iopm12 || e12 <= iopm02);
        }
        if msrpm12 != 0 && msrpm02 != 0 {
            let e12 = msrpm12
                .checked_add(crate::shadow_asid::MSRPM_SIZE_BYTES)
                .unwrap();
            let e02 = msrpm02
                .checked_add(crate::shadow_asid::MSRPM_SIZE_BYTES)
                .unwrap();
            assert!(e02 <= msrpm12 || e12 <= msrpm02);
        }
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

#[kani::proof]
fn kani_nested_svm_depth_and_npt_disjointness() {
    let depth: u8 = kani::any();
    assert_eq!(
        validate_nested_depth(depth).is_ok(),
        depth <= MAX_NESTED_DEPTH
    );

    let l1_base: u64 = kani::any();
    let l1_pages: u64 = kani::any();
    let l2_base: u64 = kani::any();
    let l2_pages: u64 = kani::any();
    if validate_npt_frame_disjointness(l1_base, l1_pages, l2_base, l2_pages).is_ok() {
        let l1_end = l1_base + l1_pages * 4096;
        let l2_end = l2_base + l2_pages * 4096;
        assert!(l1_pages > 0 && l2_pages > 0);
        assert_eq!(l1_base & 0xfff, 0);
        assert_eq!(l2_base & 0xfff, 0);
        assert!(l1_end <= l2_base || l2_end <= l1_base);
    }
}
