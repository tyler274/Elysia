//! Bounded, zero-`kani::assume` CBMC proofs for `elysian-vmm-cow-oracle`.

use crate::cow_oracle::cow_checkpoint::{
    CowEpochTable, VcpuStateSnapshot, verify_checkpoint_restore,
};
use crate::cow_oracle::svm_oracle::{
    FolioDomain, GuestMemfdFolio, IommuPerfOptConfig, PmlRing, RmpOptTable, validate_iommu_perfopt,
};

#[kani::proof]
fn kani_cow_epoch_no_underflow_and_monotonic() {
    let mut t = CowEpochTable::<2>::new();
    let e1 = t.snapshot(0).unwrap();
    assert_eq!(e1, 1);
    assert_eq!(t.refcount(0), Some(1));
    assert_eq!(t.release(0), Ok(0));
    assert!(t.release(0).is_err());
    assert_eq!(t.refcount(0), Some(0));
}

#[kani::proof]
fn kani_checkpoint_restore_enforces_epoch_tsc_and_topology() {
    let ep: u64 = kani::any();
    let expected: u64 = kani::any();
    let apic: u32 = kani::any();
    let tsc: u64 = kani::any();
    let min_tsc: u64 = kani::any();
    let snap = VcpuStateSnapshot {
        epoch: ep,
        apic_id: apic,
        rip: 0x1000,
        rsp: 0x2000,
        tsc,
        lapic_icr: 0,
    };
    if verify_checkpoint_restore(snap, expected, 8, min_tsc).is_ok() {
        assert_eq!(ep, expected);
        assert!(apic < 8);
        assert!(tsc >= min_tsc);
    }
}

#[kani::proof]
fn kani_guest_memfd_requires_zero_scrub_barrier() {
    let mut f = GuestMemfdFolio::new_private();
    f.mark_dirty();
    // Direct conversion without zero-scrub MUST fail closed.
    assert!(f.commit_domain(FolioDomain::Shared).is_err());
    assert_eq!(f.domain(), FolioDomain::Private);

    assert!(f.begin_zero_scrub().is_ok());
    // Committing before scrub completes MUST fail closed.
    assert!(f.commit_domain(FolioDomain::Shared).is_err());

    assert!(f.finish_zero_scrub().is_ok());
    assert!(f.commit_domain(FolioDomain::Shared).is_ok());
    assert_eq!(f.domain(), FolioDomain::Shared);
    assert_eq!(f.generation(), 1);
}

#[kani::proof]
fn kani_rmpopt_and_iommu_fail_closed() {
    let mut rmp = RmpOptTable::<2>::new();
    let pfn: u64 = kani::any();
    let asid_a: u32 = kani::any();
    let asid_b: u32 = kani::any();
    assert!(rmp.assign(pfn, asid_a));
    // Reassigning the same PFN (cross-domain aliasing) MUST fail.
    assert!(!rmp.assign(pfn, asid_b));
    assert!(!rmp.host_write_allowed(pfn));

    let cfg = IommuPerfOptConfig {
        dma_remapping_enabled: kani::any(),
        epoch_flush_barrier: kani::any(),
        confidential_guest: kani::any(),
        tdisp_verified: kani::any(),
    };
    if validate_iommu_perfopt(cfg) {
        assert!(cfg.dma_remapping_enabled);
        assert!(cfg.epoch_flush_barrier);
        if cfg.confidential_guest {
            assert!(cfg.tdisp_verified);
        }
    }

    let mut pml = PmlRing::<2>::new();
    assert!(pml.push_dirty_gpa(0x1000).is_ok());
    assert!(pml.push_dirty_gpa(0x2000).is_ok());
    assert!(pml.push_dirty_gpa(0x3000).is_err());
    assert_eq!(pml.pop_dirty_gpa(), Some(0x1000));
}
