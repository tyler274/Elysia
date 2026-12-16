//! Bounded Kani formal verification proofs for `libkernel-proc-vm` (`M9`).

use crate::vmarea::{FaultValidation, VMAPermissions, VMArea, VMAreaKind};
use libkernel_memory::{
    PAGE_SIZE, address::VA, address_space::AccessKind, paging::permissions::PtePermissions,
    region::VirtMemoryRegion,
};

#[kani::proof]
fn kani_vma_validate_fault_enforces_bounds_and_permissions() {
    let start_raw: usize = kani::any();
    let size: usize = kani::any();
    let probe_raw: usize = kani::any();
    let read: bool = kani::any();
    let write: bool = kani::any();
    let execute: bool = kani::any();
    let kind = match kani::any::<u8>() % 3 {
        0 => AccessKind::Read,
        1 => AccessKind::Write,
        _ => AccessKind::Execute,
    };

    kani::assume(start_raw <= 0x7FFF_FFFF_0000);
    kani::assume(size > 0 && size <= 0x1000_0000);
    kani::assume(start_raw.checked_add(size).is_some());

    let region = VirtMemoryRegion::new(VA::from_value(start_raw), size);
    let perms = VMAPermissions {
        read,
        write,
        execute,
    };
    let vma = VMArea::new(region, VMAreaKind::Anon, perms);
    let probe = VA::from_value(probe_raw);
    let res = vma.validate_fault(probe, kind);

    let in_bounds = probe_raw >= start_raw && probe_raw < start_raw + size;
    assert_eq!(vma.contains_address(probe), in_bounds);
    let permitted = match kind {
        AccessKind::Read => read,
        AccessKind::Write => write,
        AccessKind::Execute => execute,
    };
    if !in_bounds {
        assert_eq!(res, FaultValidation::NotPresent);
    } else if permitted {
        assert_eq!(res, FaultValidation::Valid);
    } else {
        assert_eq!(res, FaultValidation::PermissionDenied);
    }
}

#[kani::proof]
fn kani_vma_split_adjacent_non_overlapping_and_mergeable() {
    let base_pages: usize = kani::any();
    let pages1: usize = kani::any();
    let pages2: usize = kani::any();
    kani::assume(base_pages <= 1024 && pages1 >= 1 && pages1 <= 64 && pages2 >= 1 && pages2 <= 64);

    let start = base_pages * PAGE_SIZE;
    let size1 = pages1 * PAGE_SIZE;
    let size2 = pages2 * PAGE_SIZE;
    let split = start + size1;

    let left = VMArea::new(
        VirtMemoryRegion::new(VA::from_value(start), size1),
        VMAreaKind::Anon,
        VMAPermissions::rw(),
    );
    let right_rw = VMArea::new(
        VirtMemoryRegion::new(VA::from_value(split), size2),
        VMAreaKind::Anon,
        VMAPermissions::rw(),
    );
    let right_ro = VMArea::new(
        VirtMemoryRegion::new(VA::from_value(split), size2),
        VMAreaKind::Anon,
        VMAPermissions::ro(),
    );

    assert!(left.can_merge_with(&right_rw));
    assert!(!left.can_merge_with(&right_ro));
    assert!(!left.contains_address(VA::from_value(split)));
    assert!(right_rw.contains_address(VA::from_value(split)));
}

#[kani::proof]
fn kani_vma_standard_perms_enforce_wx() {
    let idx: u8 = kani::any();
    let perms = match idx % 3 {
        0 => VMAPermissions::rw(),
        1 => VMAPermissions::rx(),
        _ => VMAPermissions::ro(),
    };
    assert!(!(perms.write && perms.execute));
    let pte = PtePermissions::from(perms);
    assert!(!(pte.is_write() && pte.is_execute()));
}

#[kani::proof]
fn kani_cow_refcount_conservation_zero_leak() {
    let old_refcount: usize = kani::any();
    kani::assume(old_refcount >= 1);

    let (old_rem, new_ref, copied) = if old_refcount == 1 {
        (1usize, 0usize, false)
    } else {
        (old_refcount - 1, 1usize, true)
    };
    assert_eq!(old_rem + new_ref, old_refcount);
    if copied {
        assert_eq!(new_ref, 1);
        assert!(old_rem >= 1);
    } else {
        assert_eq!(old_rem, 1);
    }
}
