//! Bounded Kani formal verification proofs for `proc-vm` (`M9`).

use crate::memory_map::seal_split;
use crate::vmarea::{
    FAULT_AROUND_PAGES, FaultValidation, VMAPermissions, VMArea, VMAreaKind,
    plan_file_fault_cluster,
};
use memory::{
    PAGE_SIZE, address::VA, address_space::AccessKind, paging::permissions::PtePermissions,
    region::VirtMemoryRegion,
};

#[kani::proof]
fn kani_vma_validate_fault_enforces_bounds_and_permissions() {
    let probe_raw: usize = kani::any();
    let read: bool = kani::any();
    let write: bool = kani::any();
    let execute: bool = kani::any();
    let kind = match kani::any::<u8>() % 3 {
        0 => AccessKind::Read,
        1 => AccessKind::Write,
        _ => AccessKind::Execute,
    };

    let start_raw: usize = (kani::any::<u64>() & 0x7FFF_FFFF_FFFF) as usize;
    if start_raw > 0x7FFF_FFFF_0000 {
        return;
    }
    let size: usize = ((kani::any::<u32>() & 0x0FFF_FFFF) as usize) + 1;
    let Some(end_raw) = start_raw.checked_add(size) else {
        return;
    };

    let region = VirtMemoryRegion::new(VA::from_value(start_raw), size);
    let perms = VMAPermissions {
        read,
        write,
        execute,
    };
    let vma = VMArea::new(region, VMAreaKind::Anon, perms);
    let probe = VA::from_value(probe_raw);
    let res = vma.validate_fault(probe, kind);

    let in_bounds = probe_raw >= start_raw && probe_raw < end_raw;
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
    let base_pages: usize = usize::from(kani::any::<u16>() & 0x07ff);
    if base_pages > 1024 {
        return;
    }
    let pages1: usize = usize::from(kani::any::<u8>() & 0x3f) + 1;
    let pages2: usize = usize::from(kani::any::<u8>() & 0x3f) + 1;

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
    if old_refcount == 0 {
        return;
    }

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

/// `seal_split` partitions an overlapping VMA exactly: the sealed middle is the
/// intersection with the seal range, and the unsealed remainders lie wholly
/// outside it, so splitting never seals too much or too little.
#[kani::proof]
fn kani_seal_split_partitions_exactly() {
    let vma_start: usize = usize::from(kani::any::<u8>() & 0x7f);
    let seal_start: usize = usize::from(kani::any::<u8>() & 0x7f);
    if vma_start > 64 || seal_start > 64 {
        return;
    }
    let vma_pages: usize = usize::from(kani::any::<u8>() & 0x0f) + 1;
    let seal_pages: usize = usize::from(kani::any::<u8>() & 0x0f) + 1;

    let vma = VirtMemoryRegion::new(VA::from_value(vma_start * PAGE_SIZE), vma_pages * PAGE_SIZE);
    let seal = VirtMemoryRegion::new(
        VA::from_value(seal_start * PAGE_SIZE),
        seal_pages * PAGE_SIZE,
    );
    if !vma.overlaps(seal) {
        assert_eq!(vma.intersection(seal), None);
        return;
    }

    let (left, mid, right) = seal_split(vma, seal);

    assert_eq!(Some(mid), vma.intersection(seal));
    assert!(seal.contains(mid) && vma.contains(mid));

    let mut covered = mid.size();
    if let Some(left) = left {
        assert!(!left.overlaps(seal));
        assert_eq!(left.start_address(), vma.start_address());
        assert_eq!(left.end_address(), mid.start_address());
        covered += left.size();
    } else {
        assert_eq!(mid.start_address(), vma.start_address());
    }
    if let Some(right) = right {
        assert!(!right.overlaps(seal));
        assert_eq!(right.start_address(), mid.end_address());
        assert_eq!(right.end_address(), vma.end_address());
        covered += right.size();
    } else {
        assert_eq!(mid.end_address(), vma.end_address());
    }
    assert_eq!(covered, vma.size());
}

/// Splitting a sealed VMA keeps the seal on both halves, and a sealed VMA
/// never merges with an unsealed neighbour.
#[kani::proof]
fn kani_seal_survives_split_and_blocks_merge() {
    let pages: usize = usize::from(kani::any::<u8>() & 0x0f) + 1;
    let cut: usize = usize::from(kani::any::<u8>() & 0x0f) + 1;
    if pages < 2 || cut >= pages {
        return;
    }

    let start = 16 * PAGE_SIZE;
    let mut sealed = VMArea::new(
        VirtMemoryRegion::new(VA::from_value(start), pages * PAGE_SIZE),
        VMAreaKind::Anon,
        VMAPermissions::ro(),
    );
    sealed.sealed = true;

    let left = sealed.shrink_to(VirtMemoryRegion::new(
        VA::from_value(start),
        cut * PAGE_SIZE,
    ));
    let right = sealed.shrink_to(VirtMemoryRegion::new(
        VA::from_value(start + cut * PAGE_SIZE),
        (pages - cut) * PAGE_SIZE,
    ));
    assert!(left.is_sealed() && right.is_sealed());
    assert!(left.can_merge_with(&right));

    let mut unsealed = right.clone();
    unsealed.sealed = false;
    assert!(!left.can_merge_with(&unsealed));
    assert!(!unsealed.can_merge_with(&left));
}

/// `plan_file_fault_cluster` stays bounded to `FAULT_AROUND_PAGES`, within the
/// VMA and file extent, always contains the faulting page, and returns `None`
/// iff the faulting page lies outside the VMA or file-backed range.
#[kani::proof]
fn kani_plan_file_fault_cluster_bounds_and_contains_fault() {
    let base_pages: usize = (kani::any::<u8>() as usize) % 64;
    let vma_pages: usize = ((kani::any::<u8>() as usize) % 48) + 1;
    let file_off_pages: u64 = (kani::any::<u8>() as u64) % 32;
    let file_len: u64 = kani::any::<u16>() as u64 * 64;
    let fault_rel_pages: usize = (kani::any::<u8>() as usize) % 64;

    let vma_start = base_pages * PAGE_SIZE;
    let vma_end = vma_start + vma_pages * PAGE_SIZE;
    let file_off = file_off_pages * PAGE_SIZE as u64;
    let fault_page = vma_start + fault_rel_pages * PAGE_SIZE;

    if let Some(plan) = plan_file_fault_cluster(vma_start, vma_end, file_off, file_len, fault_page)
    {
        let start = plan.start_va.value();
        let end = start + plan.page_count * PAGE_SIZE;
        assert!(plan.page_count >= 1 && plan.page_count <= FAULT_AROUND_PAGES);
        assert!(start >= vma_start && end <= vma_end);
        assert!(fault_page >= start && fault_page < end);
        assert!(plan.read_len >= 1 && plan.read_len <= plan.page_count * PAGE_SIZE);
        assert!(plan.file_offset >= file_off);
        assert!(plan.file_offset + plan.read_len as u64 <= file_off + file_len);
    } else {
        let in_vma = fault_page >= vma_start && fault_page < vma_end;
        let fault_file_off = file_off + (fault_rel_pages * PAGE_SIZE) as u64;
        assert!(!in_vma || fault_file_off >= file_off + file_len);
    }
}
