//! Zero-`kani::assume` bounded formal verification harnesses for `vmm-nested-multi`.

use crate::arm64_nv2::{
    Arm64Nv2State, Nv2AccessAction, Nv2Sysreg, VNCR_PAGE_SIZE, classify_vncr_redirect,
    validate_nv2_state,
};
use crate::dispatch::{NestedArch, NestedVcpuCtx};
use crate::hyperv::{
    MAX_NESTED_DEPTH, MIN_GUEST_VSOCK_CID, VMADDR_CID_ANY, VMADDR_CID_HOST, VMBUS_OFFER_MSG_SIZE,
    VmbusChannelFsm, VmbusOfferMsg, VmbusRingHeader, hvsock_guid_to_vsock_port,
    validate_hvsock_cid_isolation, validate_nested_depth, vsock_port_to_hvsock_guid,
};
use crate::riscv_h::{HgatpMode, decode_guest_fault_gpa, decode_hgatp};
use crate::vmcs12::{EVMCS_CLEAN_ALL, EvmcsHeader, Vmcs12State, VmxMode, validate_vmcs12_entry};

#[kani::proof]
fn kani_evmcs_header_roundtrip_and_bounds() {
    let raw: [u8; EvmcsHeader::SIZE] = kani::any();
    if let Ok(hdr) = EvmcsHeader::decode(&raw) {
        assert!((hdr.clean_fields & !EVMCS_CLEAN_ALL) == 0);
        assert_eq!(EvmcsHeader::decode(&hdr.encode()), Ok(hdr));
    }
}

#[kani::proof]
fn kani_vmcs12_entry_rejects_invalid_cr0_and_mode() {
    let cr0: u64 = kani::any();
    let cr4: u64 = kani::any();
    let ept: u64 = kani::any();
    let state = Vmcs12State {
        revision_id: crate::vmcs12::VMCS12_REVISION,
        enlightened: false,
        mode: VmxMode::VmxRoot,
        clean_fields: 0,
        guest_cr0: cr0,
        guest_cr4: cr4,
        guest_rip: 0,
        guest_rsp: 0,
        ept_pointer: ept,
        ept_enabled: kani::any(),
        exit_reason: None,
        exit_qualification: 0,
    };
    if validate_vmcs12_entry(&state, 0, u64::MAX, 0, u64::MAX).is_ok() {
        assert!(((cr0 & (1 << 31)) == 0) || ((cr0 & 1) != 0));
    }
}

#[kani::proof]
fn kani_arm64_nv2_vncr_offset_in_page() {
    let hcr: u64 = kani::any();
    let vncr: u64 = kani::any();
    let vttbr: u64 = kani::any();
    let guest_el: u8 = kani::any();
    let state = Arm64Nv2State {
        hcr_el2: hcr,
        vncr_el2: vncr,
        vttbr_el2: vttbr,
        elr_el2: 0,
        spsr_el2: 0,
        guest_el,
    };
    if validate_nv2_state(&state).is_ok() {
        assert!(guest_el <= 2);
    }
    if let Nv2AccessAction::VncrOffset(off) = classify_vncr_redirect(hcr, Nv2Sysreg::VtcrEl2) {
        assert!((off & 7) == 0);
        assert!((off as u64) + 8 <= VNCR_PAGE_SIZE);
    }
}

#[kani::proof]
fn kani_riscv_h_hgatp_and_gpa_safe() {
    let raw: u64 = kani::any();
    if let Ok(decoded) = decode_hgatp(raw) {
        assert!(decoded.vmid <= 16_383);
        if !matches!(decoded.mode, HgatpMode::Bare) {
            assert!((decoded.ppn & 0x3) == 0);
        }
    }
    let stval: u64 = kani::any();
    let htval: u64 = kani::any();
    if let Ok(gpa) = decode_guest_fault_gpa(stval, htval) {
        assert_eq!(gpa & 0x3, stval & 0x3);
    }
}

#[kani::proof]
fn kani_hvsock_guid_and_offer_roundtrip() {
    let port: u32 = kani::any();
    let guid = vsock_port_to_hvsock_guid(port);
    assert_eq!(hvsock_guid_to_vsock_port(&guid), Ok(port));

    let raw: [u8; VMBUS_OFFER_MSG_SIZE] = kani::any();
    if let Ok(offer) = VmbusOfferMsg::decode(&raw) {
        assert_eq!(VmbusOfferMsg::decode(&offer.encode()), Ok(offer));
        let mut fsm = VmbusChannelFsm::new();
        assert!(!fsm.can_transfer());
        assert!(fsm.on_offer(&offer).is_ok());
        assert!(!fsm.can_transfer());
    }
}

#[kani::proof]
fn kani_vmbus_ring_conservation() {
    let cap_shift = kani::any::<u8>() & 0x0f;
    let cap = 1u32 << (cap_shift as u32 + 4);
    let wi: u32 = kani::any();
    let ri: u32 = kani::any();
    let hdr = VmbusRingHeader {
        write_index: wi,
        read_index: ri,
        interrupt_mask: 0,
        pending_send_sz: 0,
    };
    if let (Ok(used), Ok(free)) = (hdr.bytes_to_read(cap), hdr.bytes_to_write(cap)) {
        assert_eq!(used + free + 1, cap);
    }
}

#[kani::proof]
fn kani_hvsock_cid_isolation_and_depth_cap() {
    let depth: u8 = kani::any();
    assert_eq!(
        validate_nested_depth(depth).is_ok(),
        depth <= MAX_NESTED_DEPTH
    );

    let bound: u32 = kani::any();
    let src: u32 = kani::any();
    let dst: u32 = kani::any();
    let from_guest: bool = kani::any();
    if validate_hvsock_cid_isolation(bound, src, dst, from_guest).is_ok() {
        assert!(bound >= MIN_GUEST_VSOCK_CID && bound != VMADDR_CID_ANY);
        if from_guest {
            assert_eq!(src, bound);
            assert_ne!(src, VMADDR_CID_HOST);
            assert_eq!(dst, VMADDR_CID_HOST);
        } else {
            assert_eq!(src, VMADDR_CID_HOST);
            assert_eq!(dst, bound);
        }
    }
}

#[kani::proof]
fn kani_nested_vcpu_ctx_depth_and_mode_invariant() {
    let arch_idx: u8 = kani::any();
    let arch = match arch_idx % 3 {
        0 => NestedArch::Vmx12,
        1 => NestedArch::Arm64Nv2,
        _ => NestedArch::RiscvH,
    };
    let start_depth: u8 = kani::any();
    match NestedVcpuCtx::new(arch, start_depth) {
        Ok(ctx) => {
            assert!(ctx.depth() <= MAX_NESTED_DEPTH);
            assert!(!ctx.is_in_l2());
            assert_eq!(ctx.exit_count(), 0);
        }
        Err(_) => {
            assert!(start_depth > MAX_NESTED_DEPTH);
        }
    }
}
