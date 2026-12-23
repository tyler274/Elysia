//! Integration tests for `vmm::cow_oracle`.

use crate::cow_oracle::{
    CowEpochTable, FolioDomain, FolioTransitionError, GuestMemfdFolio, IommuPerfOptConfig,
    PmlError, PmlRing, RmpOptTable, VcpuRestoreError, VcpuStateSnapshot, validate_iommu_perfopt,
    verify_checkpoint_restore,
};

#[test]
fn cow_checkpoint_epoch_and_vcpu_restore_verification() {
    let mut table = CowEpochTable::<4>::new();
    let e1 = table.snapshot(0).unwrap();
    let e2 = table.snapshot(0).unwrap();
    assert_eq!((e1, e2), (1, 2));
    assert_eq!(table.refcount(0), Some(2));

    let good = VcpuStateSnapshot {
        epoch: 2,
        apic_id: 1,
        rip: 0xFFFF_8000_0010_0000,
        rsp: 0xFFFF_8000_0020_0000,
        tsc: 5000,
        lapic_icr: 100,
    };
    assert!(verify_checkpoint_restore(good, 2, 8, 4000).is_ok());
    assert_eq!(
        verify_checkpoint_restore(good, 1, 8, 4000),
        Err(VcpuRestoreError::EpochMismatch)
    );
    assert_eq!(
        verify_checkpoint_restore(good, 2, 1, 4000),
        Err(VcpuRestoreError::InvalidApicId)
    );
    assert_eq!(
        verify_checkpoint_restore(good, 2, 8, 6000),
        Err(VcpuRestoreError::TscRegression)
    );
    let non_canon = VcpuStateSnapshot {
        rip: 0x0000_FFFF_0000_0000,
        ..good
    };
    assert_eq!(
        verify_checkpoint_restore(non_canon, 2, 8, 4000),
        Err(VcpuRestoreError::NonCanonicalAddress)
    );

    assert_eq!(table.release(0), Ok(1));
    assert_eq!(table.release(0), Ok(0));
    assert_eq!(table.release(0), Err(VcpuRestoreError::RefcountError));
}

#[test]
fn svm_pml_rmpopt_guest_memfd_and_iommu_perfopt() {
    let mut pml = PmlRing::<2>::new();
    assert_eq!(pml.push_dirty_gpa(0x1001), Err(PmlError::MisalignedGpa));
    assert!(pml.push_dirty_gpa(0x1000).is_ok());
    assert!(pml.push_dirty_gpa(0x2000).is_ok());
    assert_eq!(pml.push_dirty_gpa(0x3000), Err(PmlError::BufferFull));
    assert_eq!(pml.pop_dirty_gpa(), Some(0x1000));
    assert_eq!(pml.pop_dirty_gpa(), Some(0x2000));
    assert_eq!(pml.pop_dirty_gpa(), None);

    let mut rmp = RmpOptTable::<4>::new();
    assert!(rmp.assign(0x100, 1));
    assert!(!rmp.assign(0x100, 2)); // cross-ASID aliasing rejected
    assert!(!rmp.pvalidate(0x100, 2));
    assert!(rmp.pvalidate(0x100, 1));
    assert!(!rmp.host_write_allowed(0x100));

    let mut folio = GuestMemfdFolio::new_private();
    folio.mark_dirty();
    assert_eq!(
        folio.commit_domain(FolioDomain::Shared),
        Err(FolioTransitionError::MissingScrubBarrier)
    );
    folio.begin_zero_scrub().unwrap();
    assert_eq!(
        folio.commit_domain(FolioDomain::Shared),
        Err(FolioTransitionError::MissingScrubBarrier)
    );
    folio.finish_zero_scrub().unwrap();
    folio.commit_domain(FolioDomain::Shared).unwrap();
    assert_eq!(folio.domain(), FolioDomain::Shared);
    assert_eq!(folio.generation(), 1);

    assert!(validate_iommu_perfopt(IommuPerfOptConfig {
        dma_remapping_enabled: true,
        epoch_flush_barrier: true,
        confidential_guest: true,
        tdisp_verified: true,
    }));
    assert!(!validate_iommu_perfopt(IommuPerfOptConfig {
        dma_remapping_enabled: true,
        epoch_flush_barrier: true,
        confidential_guest: true,
        tdisp_verified: false,
    }));
}
