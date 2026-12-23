// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani CBMC proofs for `elysian-rdma-nvirt-oracle`.

use crate::rdma_nvirt_oracle::nvirt_oracle::{
    GuestMode, HypervisorKind, VmcbShadowPolicy, audit_vmcb_policy,
};
use crate::rdma_nvirt_oracle::rdma_oracle::{
    ACCESS_LOCAL_WRITE, ACCESS_REMOTE_ATOMIC, ACCESS_REMOTE_WRITE, CqQpRing, DCQCN_SCALE,
    DcqcnParams, MrError, MrSpec, QpState, dcqcn_step, qp_transition_allowed, validate_mr_region,
};

#[kani::proof]
fn kani_mr_remote_write_requires_local_write_and_checks_overflow() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let lkey: u32 = kani::any();
    let rkey: u32 = kani::any();
    let flags: u32 = kani::any();
    let mr = MrSpec {
        base,
        len,
        lkey,
        rkey,
        access_flags: flags,
        pinned_pages: len / 4096,
    };
    let res = validate_mr_region(mr, 4096, 1024, 0);
    if res.is_ok() {
        assert!(len > 0);
        assert!(base.checked_add(len).is_some());
        assert_eq!(base % 4096, 0);
        assert_eq!(len % 4096, 0);
        assert!(lkey != 0 && rkey != 0);
        if (flags & (ACCESS_REMOTE_WRITE | ACCESS_REMOTE_ATOMIC)) != 0 {
            assert!((flags & ACCESS_LOCAL_WRITE) != 0);
        }
    } else if len == 0 {
        assert_eq!(res, Err(MrError::ZeroLength));
    }
}

#[kani::proof]
fn kani_qp_err_state_never_exits() {
    let raw: u8 = kani::any();
    if let Some(target) = QpState::from_u8(raw) {
        assert!(!qp_transition_allowed(QpState::Err, target));
    }
}

#[kani::proof]
fn kani_dcqcn_step_preserves_bounds() {
    let alpha_fp: u32 = kani::any();
    let g_fp: u32 = kani::any();
    let min_rate_mbps: u32 = kani::any();
    let max_rate_mbps: u32 = kani::any();
    let cur_rate_mbps: u32 = kani::any();
    let ecn_marked: bool = kani::any();
    let cnp_received: bool = kani::any();

    let out = dcqcn_step(DcqcnParams {
        alpha_fp,
        g_fp,
        min_rate_mbps,
        max_rate_mbps,
        cur_rate_mbps,
        ecn_marked,
        cnp_received,
    });
    assert!(out.alpha_fp <= DCQCN_SCALE);
    assert!(out.min_rate_mbps >= 1);
    assert!(out.cur_rate_mbps >= out.min_rate_mbps);
    assert!(out.cur_rate_mbps <= out.max_rate_mbps);
}

#[kani::proof]
fn kani_vmcb_policy_enforces_cve_immunity() {
    let p = VmcbShadowPolicy {
        intercept_vmrun: kani::any(),
        intercept_cr3: kani::any(),
        intercept_msr_efer: kani::any(),
        npt_enabled: kani::any(),
        npt_no_wx: kani::any(),
        asid_isolated: kani::any(),
        nested_gif_masked: kani::any(),
        tlb_flush_on_exit: kani::any(),
        sanitize_tlb_control: kani::any(),
        validate_pa_width: kani::any(),
        enforce_reserved_bits: kani::any(),
        guest_phys_bits: kani::any(),
        host_phys_bits: kani::any(),
    };
    let report = audit_vmcb_policy(HypervisorKind::Svm, GuestMode::L2, p);
    if report.passed {
        assert!(report.cve_2026_89775_immune);
        assert!(report.cve_2026_99312_immune);
        assert!(p.intercept_vmrun && p.intercept_msr_efer && p.nested_gif_masked);
        assert!(p.npt_enabled && p.npt_no_wx && p.asid_isolated);
        assert!(p.sanitize_tlb_control && p.tlb_flush_on_exit);
        assert!(p.validate_pa_width && p.enforce_reserved_bits);
        assert!(p.guest_phys_bits >= 32 && p.guest_phys_bits <= p.host_phys_bits);
        assert!(p.host_phys_bits <= 52);
    }
}

#[kani::proof]
fn kani_cq_qp_ring_bounded_roundtrip() {
    let a: usize = kani::any();
    let b: usize = kani::any();
    let ring = CqQpRing::<2>::new();
    assert!(ring.is_empty());
    assert!(ring.try_push(a));
    assert!(ring.try_push(b));
    assert!(!ring.try_push(0));
    assert_eq!(ring.len(), 2);
    assert_eq!(ring.try_pop(), Some(a));
    assert_eq!(ring.try_pop(), Some(b));
    assert_eq!(ring.try_pop(), None);
    assert!(ring.is_empty());
}
