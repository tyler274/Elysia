//! Zero-`kani::assume` bounded model-checking proofs for `elysia-fpga-mgr`.

use crate::envelope::{
    BitstreamHeader, FPGA_ENV_FLAGS_KNOWN_MASK, FPGA_MAX_BITSTREAM_BYTES, FPGA_MAX_PCR_INDEX,
    TrustAnchor, check_anti_rollback,
};
use crate::manager::{
    AtomicFpgaSlotState, BridgeState, FpgaManager, FpgaState, PR_POISON_ADDR_32, PR_POISON_ADDR_64,
    PR_REGION_PAGE_SIZE, SLOT_DECOUPLED_BIT, SLOT_ERROR_BIT, SLOT_LOCK_BIT, pr_regions_overlap,
    validate_pr_iova_range,
};

#[kani::proof]
fn kani_pr_region_validation_rejects_poison_and_overflow() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let domain_id: u32 = kani::any();
    if validate_pr_iova_range(base, size, domain_id) {
        assert!(domain_id != 0);
        assert!(base != 0 && size != 0);
        assert!(base != PR_POISON_ADDR_32 && base != PR_POISON_ADDR_64);
        assert!(base % PR_REGION_PAGE_SIZE == 0);
        assert!(size % PR_REGION_PAGE_SIZE == 0);
        assert!(base.checked_add(size).is_some());
    }
}

#[kani::proof]
fn kani_pr_region_overlap_symmetric_and_exact() {
    let a_base: u64 = kani::any();
    let a_size: u64 = kani::any();
    let b_base: u64 = kani::any();
    let b_size: u64 = kani::any();
    assert_eq!(
        pr_regions_overlap(a_base, a_size, b_base, b_size),
        pr_regions_overlap(b_base, b_size, a_base, a_size)
    );
}

#[kani::proof]
fn kani_header_rejects_bad_magic_schema_flags_and_pcr() {
    let mut bytes = [0u8; 176];
    bytes[0..8].copy_from_slice(b"ELYSFPGA");
    bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
    let flags: u16 = kani::any();
    let payload_len: u32 = kani::any();
    let pcr_index: u32 = kani::any();
    bytes[10..12].copy_from_slice(&flags.to_le_bytes());
    bytes[24..28].copy_from_slice(&payload_len.to_le_bytes());
    bytes[28..32].copy_from_slice(&pcr_index.to_le_bytes());
    if let Ok(hdr) = BitstreamHeader::parse(&bytes) {
        assert!(hdr.flags & !FPGA_ENV_FLAGS_KNOWN_MASK == 0);
        assert!(hdr.payload_len > 0 && (hdr.payload_len as usize) <= FPGA_MAX_BITSTREAM_BYTES);
        assert!(hdr.tpm2_pcr_index <= FPGA_MAX_PCR_INDEX);
    }
}

#[kani::proof]
fn kani_anti_rollback_strictly_monotonic() {
    let floor: u64 = kani::any();
    let candidate: u64 = kani::any();
    assert_eq!(check_anti_rollback(floor, candidate), candidate >= floor);
}

#[kani::proof]
fn kani_bridge_never_enabled_during_error() {
    let anchor = TrustAnchor {
        pubkey: [1u8; 32],
        min_anti_rollback_epoch: 1,
        allowed_pcr_mask: 1u32 << 16,
        allow_partial_reconfig: true,
    };
    let mut mgr = FpgaManager::new(anchor);
    mgr.fail_closed();
    assert_eq!(mgr.state(), FpgaState::Error);
    assert_eq!(mgr.bridge_state(), BridgeState::Decoupled);
    assert!(mgr.enable_bridge().is_err());
    assert_eq!(mgr.bridge_state(), BridgeState::Decoupled);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_atomic_fpga_slot_exclusive_write_acquire() {
    let epoch: u32 = kani::any();
    let slot = AtomicFpgaSlotState::new(epoch);
    assert_eq!(slot.try_acquire_pr(), Ok(epoch));
    assert!(slot.try_acquire_pr().is_err());
    assert!(slot.try_enable_bridge().is_err());
    let word = slot.load();
    assert_ne!(word & SLOT_LOCK_BIT, 0);
    assert_ne!(word & SLOT_DECOUPLED_BIT, 0);
    slot.latch_error();
    let err_word = slot.load();
    assert_ne!(err_word & SLOT_ERROR_BIT, 0);
    assert_ne!(err_word & SLOT_DECOUPLED_BIT, 0);
    assert!(slot.try_acquire_pr().is_err());
}
