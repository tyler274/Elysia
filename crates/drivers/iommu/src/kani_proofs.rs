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
