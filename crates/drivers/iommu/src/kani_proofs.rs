//! Zero-`kani::assume` Kani formal verification proofs for `iommu::vm_domain` (`DAB-213`).

use crate::amd_vi::PASSTHROUGH_DOMAIN_ID;
use crate::vm_domain::{VmDomainError, VmId, is_valid_vm_domain_id};

#[kani::proof]
fn kani_vm_domain_id_never_zero_or_passthrough() {
    let raw_vm: u32 = kani::any();
    let domain_id: u16 = kani::any();
    match VmId::new(raw_vm) {
        Some(id) => assert!(id.get() != 0),
        None => assert!(raw_vm == 0),
    }
    let ok = is_valid_vm_domain_id(domain_id);
    if ok {
        assert!(domain_id != 0 && domain_id != PASSTHROUGH_DOMAIN_ID);
    } else {
        assert!(domain_id == 0 || domain_id == PASSTHROUGH_DOMAIN_ID);
    }
}

#[kani::proof]
fn kani_vm_domain_revoke_before_free_sound() {
    use crate::quarantine::PhysRange;
    use crate::vm_domain::VmDmaEpochLatch;

    // 1. Symbolic PhysRange validation and overlap symmetry.
    let s0: u64 = kani::any();
    let l0: u64 = kani::any();
    let s1: u64 = kani::any();
    let l1: u64 = kani::any();
    if let (Ok(a), Ok(b)) = (
        PhysRange::from_start_len(s0, l0),
        PhysRange::from_start_len(s1, l1),
    ) {
        assert!(a.end > a.start);
        assert!(b.end > b.start);
        assert!(a.overlaps(b) == b.overlaps(a));
    }

    // 2. Symbolic revoke-before-free latch semantics.
    let latch = VmDmaEpochLatch::new();
    assert!(!latch.is_reclaimable());
    let probe_epoch: u64 = kani::any();
    let pending = latch.begin_revoke();
    assert!(pending == 1);
    assert!(!latch.is_reclaimable());
    if probe_epoch != pending {
        assert!(latch.ack_epoch(probe_epoch) == Err(VmDomainError::FenceEpochMismatch));
        assert!(!latch.is_reclaimable());
    }
    assert!(latch.ack_epoch(pending).is_ok());
    assert!(latch.is_reclaimable());
}

#[kani::proof]
fn kani_hw_mmio_bus_fault_and_ecam_bounds() {
    use crate::hw_safeguards::{
        MMIO_BUS_FAULT_32, MMIO_BUS_FAULT_64, MaliciousHwError, PCIE_ECAM_FUNC_BYTES,
        poll_mmio_u32_bounded, poll_mmio_u64_bounded, validate_pcie_ecam_access,
    };

    assert_eq!(
        poll_mmio_u32_bounded(4, || MMIO_BUS_FAULT_32, |_| true),
        Err(MaliciousHwError::BusFault)
    );
    assert_eq!(
        poll_mmio_u64_bounded(4, || MMIO_BUS_FAULT_64, |_| true),
        Err(MaliciousHwError::BusFault)
    );

    let ecam_base: u64 = kani::any();
    let bus: u8 = kani::any();
    let dev: u8 = kani::any();
    let fun: u8 = kani::any();
    let reg: u16 = kani::any();
    let width: u16 = kani::any();
    if let Ok(addr) = validate_pcie_ecam_access(ecam_base, bus, dev, fun, reg, width) {
        assert!(dev < 32 && fun < 8);
        assert!(width == 1 || width == 2 || width == 4);
        assert!((reg & (width - 1)) == 0);
        assert!(reg.saturating_add(width) <= PCIE_ECAM_FUNC_BYTES);
        assert!(addr >= ecam_base);
    }
}

#[kani::proof]
fn kani_hw_bar_validation_and_copy_once_sound() {
    use crate::hw_safeguards::{CopyOnceDescriptor, MMIO_BUS_FAULT_64, validate_pcie_bar_range};
    use crate::quarantine::PhysRange;

    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let win_start: u64 = kani::any();
    let win_len: u64 = kani::any();
    if let Ok(window) = PhysRange::from_start_len(win_start, win_len) {
        if let Ok(bar) = validate_pcie_bar_range(base, size, window) {
            assert!(base != MMIO_BUS_FAULT_64);
            assert!(size >= 4096 && size.is_power_of_two());
            assert!((base & (size - 1)) == 0);
            assert!(bar.start >= window.start && bar.end <= window.end);
            assert!(bar.end > bar.start);
        }
    }

    let raw: [u8; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    if let Ok(desc) = CopyOnceDescriptor::<4>::capture_and_validate(&raw, |b| b[0] == raw[0]) {
        assert_eq!(desc.as_bytes(), &raw);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_hw_poison_quarantine_never_reused() {
    use crate::hw_safeguards::PoisonPageQuarantine;
    use crate::quarantine::PhysRange;

    let pfn: u64 = kani::any();
    let start: u64 = kani::any();
    let len: u64 = kani::any();
    let mut q = PoisonPageQuarantine::<2>::new();
    assert!(q.record_mce_poison(pfn).is_ok());
    assert!(q.is_poisoned(pfn));
    if let Ok(range) = PhysRange::from_start_len(start, len) {
        let first = range.start / 4096;
        let last = range.end / 4096;
        assert_eq!(q.range_contains_poison(range), pfn >= first && pfn < last);
    }
}
