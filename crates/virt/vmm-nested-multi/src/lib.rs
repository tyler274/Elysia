//! Pure-safe `#![no_std]` multi-arch nested virtualization and Hyper-V LIS crate.
//!
//! Provides `#![forbid(unsafe_code)]` protocol models and validators for:
//! - Intel `VMCS12` and Hyper-V enlightened VMCS (`eVMCS`) v1 ([`vmcs12`]).
//! - ARM64 nested virtualization (`HCR_EL2.NV2` and `VNCR_EL2`, [`arm64_nv2`]).
//! - RISC-V `H`-extension CSR decoding and trap reflection ([`riscv_h`]).
//! - Hyper-V `hv_vmbus` channel codec/FSM and `hv_sock` GUID mapping ([`hyperv`]).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod arm64_nv2;
pub mod dispatch;
pub mod hyperv;
pub mod riscv_h;
pub mod vmcs12;

#[cfg(kani)]
mod kani_proofs;

pub use arm64_nv2::{
    Arm64Nv2Error, Arm64Nv2State, HCR_EL2_AT, HCR_EL2_NV, HCR_EL2_NV1, HCR_EL2_NV2, HCR_EL2_RW,
    HCR_EL2_VM, Nv2AccessAction, Nv2Sysreg, VNCR_ALIGN_MASK, VNCR_PAGE_SIZE,
    classify_vncr_redirect, enter_l2_nv2, exit_l2_nv2, validate_nv2_state,
};
pub use dispatch::{MAX_DISPATCH_DEPTH, NestedArch, NestedDispatchError, NestedVcpuCtx};
pub use hyperv::{
    CHANNELMSG_CLOSECHANNEL, CHANNELMSG_INITIATE_CONTACT, CHANNELMSG_OFFERCHANNEL,
    CHANNELMSG_OPENCHANNEL, CHANNELMSG_OPENCHANNEL_RESULT, CHANNELMSG_VERSION_RESPONSE,
    HVSOCK_GUID_SUFFIX, HypervError, MAX_NESTED_DEPTH, MIN_GUEST_VSOCK_CID, VMADDR_CID_ANY,
    VMADDR_CID_HOST, VMBUS_CHANNEL_TLNPI_PROVIDER_OFFER, VMBUS_OFFER_MSG_SIZE,
    VMBUS_RING_HEADER_SIZE, VmbusChannelFsm, VmbusChannelState, VmbusOfferMsg, VmbusRingHeader,
    hvsock_guid_to_vsock_port, validate_hvsock_cid_isolation, validate_nested_depth,
    vsock_port_to_hvsock_guid,
};
pub use riscv_h::{
    DecodedHgatp, HGATP64_MODE_SHIFT, HGATP64_PPN_MASK, HGATP64_VMID_MASK, HGATP64_VMID_SHIFT,
    HSTATUS_SPV, HSTATUS_SPVP, HSTATUS_VTSR, HSTATUS_VTW, HgatpMode, RiscvHError, RiscvHState,
    decode_guest_fault_gpa, decode_hgatp, reflect_vs_trap, validate_riscv_h_entry,
};
pub use vmcs12::{
    CR0_PE, CR0_PG, CR4_VMXE, EVMCS_CLEAN_ALL, EVMCS_CLEAN_GUEST_GRP1, EVMCS_CLEAN_GUEST_GRP2,
    EVMCS_VERSION_1, EvmcsHeader, VMCS12_REVISION, VMCS12_SIZE, Vmcs12Error, Vmcs12State,
    VmxExitReason, VmxMode, enter_l2, reflect_vmexit, validate_vmcs12_entry,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmcs12_and_evmcs_entry_exit_lifecycle() {
        let hdr = EvmcsHeader {
            revision_id: EVMCS_VERSION_1,
            abort_indicator: 0,
            clean_fields: EVMCS_CLEAN_ALL,
        };
        assert_eq!(EvmcsHeader::decode(&hdr.encode()), Ok(hdr));
        assert_eq!(EvmcsHeader::decode(&[0u8; 4]), Err(Vmcs12Error::Truncated));

        let mut state = Vmcs12State {
            revision_id: EVMCS_VERSION_1,
            enlightened: true,
            mode: VmxMode::VmxRoot,
            clean_fields: EVMCS_CLEAN_ALL,
            guest_cr0: CR0_PE | CR0_PG,
            guest_cr4: CR4_VMXE,
            guest_rip: 0x1000,
            guest_rsp: 0x4000,
            // WB memory type (6), 4-level walk (3 << 3), aligned PML4 base.
            ept_pointer: 0x0020_0000 | (3 << 3) | 6,
            ept_enabled: true,
            exit_reason: None,
            exit_qualification: 0,
        };
        enter_l2(&mut state, CR0_PE, u64::MAX, CR4_VMXE, u64::MAX).unwrap();
        assert_eq!(state.mode, VmxMode::L2Running);

        reflect_vmexit(&mut state, VmxExitReason::EptViolation, 0x7, 0x1004).unwrap();
        assert_eq!(state.mode, VmxMode::VmxRoot);
        assert_eq!(state.exit_reason, Some(VmxExitReason::EptViolation.raw()));
        assert_eq!(state.clean_fields & EVMCS_CLEAN_GUEST_GRP1, 0);
        assert_eq!(state.clean_fields & EVMCS_CLEAN_GUEST_GRP2, 0);

        // CR0.PG without CR0.PE must fail closed.
        state.guest_cr0 = CR0_PG;
        assert_eq!(
            validate_vmcs12_entry(&state, 0, u64::MAX, 0, u64::MAX),
            Err(Vmcs12Error::InvalidGuestCr0)
        );
    }

    #[test]
    fn arm64_nv2_validation_and_vncr_redirection() {
        let mut state = Arm64Nv2State {
            hcr_el2: HCR_EL2_RW | HCR_EL2_NV | HCR_EL2_NV2 | HCR_EL2_VM,
            vncr_el2: 0x8000_1000,
            vttbr_el2: 0x8000_2000,
            elr_el2: 0,
            spsr_el2: 0,
            guest_el: 2,
        };
        enter_l2_nv2(&mut state).unwrap();
        assert_eq!(state.guest_el, 1);
        assert_eq!(
            classify_vncr_redirect(state.hcr_el2, Nv2Sysreg::VttbrEl2),
            Nv2AccessAction::VncrOffset(0x040)
        );
        exit_l2_nv2(&mut state, 0xdead_0000, 0x05).unwrap();
        assert_eq!(state.guest_el, 2);
        assert_eq!(state.elr_el2, 0xdead_0000);

        // Missing NV bit and unaligned VNCR must fail closed.
        state.hcr_el2 = HCR_EL2_NV2;
        assert_eq!(validate_nv2_state(&state), Err(Arm64Nv2Error::MissingNvBit));
        state.hcr_el2 = HCR_EL2_NV | HCR_EL2_NV2;
        state.vncr_el2 = 0x8000_1004;
        assert_eq!(
            validate_nv2_state(&state),
            Err(Arm64Nv2Error::InvalidVncrBase)
        );
    }

    #[test]
    fn riscv_h_hgatp_decode_and_gpa_reconstruction() {
        let hgatp = (9u64 << HGATP64_MODE_SHIFT) | (42u64 << HGATP64_VMID_SHIFT) | 0x1000;
        let mut state = RiscvHState {
            hstatus: HSTATUS_SPV | HSTATUS_VTW,
            hgatp,
            vsstatus: 0,
            vsatp: 0,
            last_cause: None,
            last_fault_gpa: None,
            last_htinst: 0,
        };
        let dec = validate_riscv_h_entry(&state).unwrap();
        assert_eq!(dec.mode, HgatpMode::Sv48x4);
        assert_eq!(dec.vmid, 42);
        assert_eq!(dec.ppn, 0x1000);

        let gpa = reflect_vs_trap(&mut state, 21, 0x1002, 0x2000_0000, 0x0).unwrap();
        assert_eq!(gpa, 0x8000_0002);
        assert_eq!(
            decode_guest_fault_gpa(0, u64::MAX),
            Err(RiscvHError::GpaOverflow)
        );

        // Misaligned 16 KiB G-stage root PPN rejected.
        let bad = (8u64 << HGATP64_MODE_SHIFT) | 0x1001;
        assert_eq!(decode_hgatp(bad), Err(RiscvHError::MisalignedHgatpRoot));
    }

    #[test]
    fn hyperv_hvsock_guid_fsm_and_ring_wraparound() {
        let guid = vsock_port_to_hvsock_guid(3389);
        assert_eq!(hvsock_guid_to_vsock_port(&guid), Ok(3389));
        let mut bad_guid = guid;
        bad_guid[15] ^= 0xff;
        assert_eq!(
            hvsock_guid_to_vsock_port(&bad_guid),
            Err(HypervError::NotHvsockGuid)
        );

        let offer = VmbusOfferMsg {
            interface_type: guid,
            interface_instance: [0xaa; 16],
            child_relid: 7,
            chn_flags: VMBUS_CHANNEL_TLNPI_PROVIDER_OFFER,
            sub_channel_index: 0,
        };
        assert_eq!(VmbusOfferMsg::decode(&offer.encode()), Ok(offer));
        assert!(offer.is_hvsock_offer());

        let mut fsm = VmbusChannelFsm::new();
        assert_eq!(fsm.begin_open(), Err(HypervError::InvalidStateTransition));
        fsm.on_offer(&offer).unwrap();
        assert!(fsm.is_hvsock);
        fsm.begin_open().unwrap();
        fsm.on_open_result(0).unwrap();
        assert!(fsm.can_transfer());
        fsm.begin_close().unwrap();
        fsm.finish_close().unwrap();
        assert_eq!(fsm.state, VmbusChannelState::Closed);

        let ring = VmbusRingHeader {
            write_index: 16,
            read_index: 4080,
            interrupt_mask: 0,
            pending_send_sz: 0,
        };
        assert_eq!(VmbusRingHeader::decode(&ring.encode(), 4096), Ok(ring));
        assert_eq!(ring.bytes_to_read(4096), Ok(32));
        assert_eq!(ring.bytes_to_write(4096), Ok(4063));
        assert_eq!(
            ring.bytes_to_read(1000),
            Err(HypervError::InvalidRingCapacity)
        );
    }

    #[test]
    fn hvsock_cid_isolation_and_nested_depth_cap() {
        assert_eq!(validate_nested_depth(2), Ok(()));
        assert_eq!(
            validate_nested_depth(3),
            Err(HypervError::NestedDepthExceeded)
        );
        assert_eq!(validate_hvsock_cid_isolation(12, 12, 2, true), Ok(()));
        assert_eq!(validate_hvsock_cid_isolation(12, 2, 12, false), Ok(()));
        assert_eq!(
            validate_hvsock_cid_isolation(12, 2, 2, true),
            Err(HypervError::VsockIsolationViolation)
        );
        assert_eq!(
            validate_hvsock_cid_isolation(12, 12, 13, true),
            Err(HypervError::VsockIsolationViolation)
        );
        assert_eq!(
            validate_hvsock_cid_isolation(2, 2, 2, true),
            Err(HypervError::VsockIsolationViolation)
        );
    }

    #[test]
    fn nested_vcpu_ctx_enforces_depth_cap_and_arch_isolation() {
        assert_eq!(
            NestedVcpuCtx::new(NestedArch::Vmx12, MAX_NESTED_DEPTH + 1),
            Err(NestedDispatchError::DepthExceeded)
        );

        let mut vmx = NestedVcpuCtx::new(NestedArch::Vmx12, 1).unwrap();
        let mut arm = Arm64Nv2State {
            hcr_el2: HCR_EL2_RW | HCR_EL2_NV | HCR_EL2_NV2 | HCR_EL2_VM,
            vncr_el2: 0x8000_1000,
            vttbr_el2: 0x8000_2000,
            elr_el2: 0,
            spsr_el2: 0,
            guest_el: 2,
        };
        assert_eq!(
            vmx.enter_l2_arm64(&mut arm),
            Err(NestedDispatchError::ArchMismatch)
        );

        let mut vmcs = Vmcs12State {
            revision_id: EVMCS_VERSION_1,
            enlightened: true,
            mode: VmxMode::VmxRoot,
            clean_fields: EVMCS_CLEAN_ALL,
            guest_cr0: CR0_PE | CR0_PG,
            guest_cr4: CR4_VMXE,
            guest_rip: 0x2000,
            guest_rsp: 0x5000,
            ept_pointer: 0x0040_0000 | (3 << 3) | 6,
            ept_enabled: true,
            exit_reason: None,
            exit_qualification: 0,
        };
        assert_eq!(
            vmx.exit_l2_vmx(&mut vmcs, VmxExitReason::Cpuid, 0, 0x2002),
            Err(NestedDispatchError::NotInL2)
        );
        vmx.enter_l2_vmx(&mut vmcs, CR0_PE, u64::MAX, CR4_VMXE, u64::MAX)
            .unwrap();
        assert_eq!(vmx.depth(), 2);
        assert!(vmx.is_in_l2());
        assert_eq!(
            vmx.enter_l2_vmx(&mut vmcs, CR0_PE, u64::MAX, CR4_VMXE, u64::MAX),
            Err(NestedDispatchError::AlreadyInL2)
        );
        vmx.exit_l2_vmx(&mut vmcs, VmxExitReason::EptViolation, 0x3, 0x2004)
            .unwrap();
        assert_eq!(vmx.depth(), 1);
        assert!(!vmx.is_in_l2());
        assert_eq!(vmx.exit_count(), 1);

        let mut deep = NestedVcpuCtx::new(NestedArch::RiscvH, MAX_NESTED_DEPTH).unwrap();
        let rv = RiscvHState {
            hstatus: HSTATUS_SPV,
            hgatp: (9u64 << HGATP64_MODE_SHIFT) | 0x1000,
            vsstatus: 0,
            vsatp: 0,
            last_cause: None,
            last_fault_gpa: None,
            last_htinst: 0,
        };
        assert_eq!(
            deep.enter_l2_riscv(&rv),
            Err(NestedDispatchError::DepthExceeded)
        );

        let mut arm_ctx = NestedVcpuCtx::new(NestedArch::Arm64Nv2, 1).unwrap();
        arm_ctx.enter_l2_arm64(&mut arm).unwrap();
        arm_ctx.exit_l2_arm64(&mut arm, 0x1234, 0x5).unwrap();
        assert_eq!(arm_ctx.exit_count(), 1);
        assert_eq!(arm_ctx.check_hvsock_route(10, 10, 2, true), Ok(()));
        assert!(matches!(
            arm_ctx.check_hvsock_route(10, 10, 11, true),
            Err(NestedDispatchError::Hyperv(
                HypervError::VsockIsolationViolation
            ))
        ));
    }
}
