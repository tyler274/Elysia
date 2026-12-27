//! Zero-`assume` Kani bounded model-checking proofs for `elysia-vgsp`.

use crate::allowlist::{DeniedCategory, RpcDecision, classify_rpc_command, is_rpc_command_allowed};
use crate::gmmu::{
    BAR0_MAX_GUEST_OFFSET, BAR0_READONLY_END, GMMU_LARGE_PAGE_BYTES, GMMU_PAGE_BYTES,
    GMMU_PTE_VALID_FLAGS, GmmuPte, translate_bar1_access, validate_bar0_access, validate_gmmu_pte,
};
use crate::handle_table::TenantId;
use crate::latch::{VGSP_EPOCH_MASK, pack_vgsp_latch, unpack_vgsp_latch};
use crate::rpc::{MAX_RPC_PAYLOAD_BYTES, RpcHeader, validate_rpc_header};
use crate::vram::{VramProfile, VramSlice, VramSliceState, intervals_disjoint};

#[kani::proof]
fn kani_default_deny_allowlist_blocks_privileged() {
    let function_id: u32 = kani::any();
    let allowed = is_rpc_command_allowed(function_id);
    if allowed {
        assert!(function_id >= 0x0001 && function_id <= 0x000A);
    }
    if function_id >= 0x1000 && function_id <= 0x5FFF {
        assert!(!allowed);
        assert!(matches!(
            classify_rpc_command(function_id),
            RpcDecision::Deny(_)
        ));
    }
    if function_id >= 0x1000 && function_id <= 0x1FFF {
        assert_eq!(
            classify_rpc_command(function_id),
            RpcDecision::Deny(DeniedCategory::VbiosAccess)
        );
    }
    if function_id >= 0x5000 && function_id <= 0x5FFF {
        assert_eq!(
            classify_rpc_command(function_id),
            RpcDecision::Deny(DeniedCategory::HostPhysicalDma)
        );
    }
}

#[kani::proof]
fn kani_rpc_header_bounds_sound() {
    let hdr = RpcHeader {
        version: kani::any(),
        flags: kani::any(),
        function_id: kani::any(),
        sequence_id: kani::any(),
        payload_len: kani::any(),
        status: kani::any(),
    };
    if validate_rpc_header(hdr).is_ok() {
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.flags.count_ones(), 1);
        assert!((hdr.payload_len as usize) <= MAX_RPC_PAYLOAD_BYTES);
    }
}

#[kani::proof]
fn kani_vgsp_latch_roundtrip_and_absorbing_fault() {
    let epoch: u32 = kani::any();
    let active: u32 = kani::any();
    let faulted: bool = kani::any();
    let raw = pack_vgsp_latch(epoch, active, faulted);
    let (e2, a2, f2) = unpack_vgsp_latch(raw);
    assert_eq!(e2, epoch & VGSP_EPOCH_MASK);
    assert_eq!(a2, active);
    assert_eq!(f2, faulted);
    let latched = pack_vgsp_latch(epoch, active, true);
    let (_, _, f3) = unpack_vgsp_latch(latched);
    assert!(f3);
}

#[kani::proof]
fn kani_gmmu_pte_strictly_within_slice() {
    let base_pa: u64 = kani::any();
    let target_pa: u64 = kani::any();
    let gva: u64 = kani::any();
    let size_bytes: u64 = kani::any();
    let flags: u64 = kani::any();
    let slice = VramSlice {
        slice_id: 1,
        owner: Some(TenantId(1)),
        base_pa,
        size_bytes: VramProfile::Profile4G.bytes(),
        profile: VramProfile::Profile4G,
        state: VramSliceState::Allocated,
        scrubbed_bytes: 0,
    };
    let pte = GmmuPte {
        gva,
        target_pa,
        size_bytes,
        flags,
    };
    if validate_gmmu_pte(pte, &slice).is_ok() {
        assert!((flags & !GMMU_PTE_VALID_FLAGS) == 0);
        assert!(size_bytes == GMMU_PAGE_BYTES || size_bytes == GMMU_LARGE_PAGE_BYTES);
        assert!(target_pa >= base_pa);
        let end = target_pa.checked_add(size_bytes).unwrap();
        let slice_end = base_pa.checked_add(slice.size_bytes).unwrap();
        assert!(end <= slice_end);
        assert!(!intervals_disjoint(
            target_pa,
            size_bytes,
            base_pa,
            slice.size_bytes
        ));
    }
}

#[kani::proof]
fn kani_bar0_and_bar1_confine_access() {
    let offset: u64 = kani::any();
    let width: u64 = kani::any();
    let is_write: bool = kani::any();
    if let Ok(off) = validate_bar0_access(offset, width, is_write) {
        assert!(width == 4 || width == 8);
        assert!(off.checked_add(width).unwrap() <= BAR0_MAX_GUEST_OFFSET);
        if is_write {
            assert!(off >= BAR0_READONLY_END);
        }
    }
    let slice = VramSlice {
        slice_id: 1,
        owner: Some(TenantId(1)),
        base_pa: 0x10_0000_0000,
        size_bytes: VramProfile::Profile4G.bytes(),
        profile: VramProfile::Profile4G,
        state: VramSliceState::Allocated,
        scrubbed_bytes: 0,
    };
    if let Ok(pa) = translate_bar1_access(offset, width, &slice) {
        assert!(pa >= slice.base_pa);
        assert!(pa.checked_add(width).unwrap() <= slice.base_pa + slice.size_bytes);
    }
}
