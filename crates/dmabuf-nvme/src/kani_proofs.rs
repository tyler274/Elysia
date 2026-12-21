//! Zero-`kani::assume` bounded model-checking harnesses for `dmabuf-nvme`.

use crate::acs_iommu::{
    AcsPortState, AmdViDomainState, P2pRouteDecision, PciBdf, evaluate_p2p_route,
};
use crate::container_scope::{
    ContainerCdiGrant, ScmRightsTransfer, validate_scm_rights_p2p_transfer,
};
use crate::p2p_fsm::{DmaBufIoCtx, DmaBufIoState};
use crate::uapi::{
    DmaDirection, IO_REGBUF_IMPORT_ALLOW_DMABUF, IO_REGBUF_TYPE_DMABUF, IoUringRegbufDesc,
    NVME_CTRL_PAGE_SIZE, SgEntry, validate_dmabuf_regbuf_desc, validate_sg_table,
};

/// Proves `validate_dmabuf_regbuf_desc` rejects invalid type, flags, reserved
/// words, user VA mixing, negative fds, and unaligned/oversized lengths.
#[kani::proof]
fn kani_regbuf_desc_strict_validation_and_bounds() {
    let reg_type: u32 = kani::any();
    let flags: u32 = kani::any();
    let size: u64 = kani::any();
    let uaddr: u64 = kani::any();
    let dmabuf_fd: i32 = kani::any();
    let target_fd: i32 = kani::any();
    let r0: u64 = kani::any();
    let r5: u64 = kani::any();
    let desc = IoUringRegbufDesc {
        reg_type,
        flags,
        size,
        uaddr,
        dmabuf_fd,
        target_fd,
        resv: [r0, 0, 0, 0, 0, r5],
    };
    let ok = validate_dmabuf_regbuf_desc(&desc).is_ok();
    let expected = reg_type == IO_REGBUF_TYPE_DMABUF
        && flags == 0
        && r0 == 0
        && r5 == 0
        && uaddr == 0
        && dmabuf_fd >= 0
        && target_fd >= 0
        && size > 0
        && size <= (u32::MAX as u64)
        && size % NVME_CTRL_PAGE_SIZE == 0;
    assert!(ok == expected);
}

/// Proves 2-segment `validate_sg_table` is overflow-free and enforces 4 KiB
/// alignment and exact total length matching (zero `kani::assume`).
#[kani::proof]
fn kani_sg_table_alignment_and_overflow_free() {
    let a0: u64 = kani::any();
    let l0: u64 = kani::any();
    let a1: u64 = kani::any();
    let l1: u64 = kani::any();
    let expected: u64 = kani::any();
    let segs = [
        SgEntry {
            dma_addr: a0,
            len: l0,
        },
        SgEntry {
            dma_addr: a1,
            len: l1,
        },
    ];
    if validate_sg_table(&segs, expected).is_ok() {
        assert!(l0 > 0 && l1 > 0);
        assert!(l0 % NVME_CTRL_PAGE_SIZE == 0 && l1 % NVME_CTRL_PAGE_SIZE == 0);
        assert!(a0 % NVME_CTRL_PAGE_SIZE == 0 && a1 % NVME_CTRL_PAGE_SIZE == 0);
        assert!(a0.checked_add(l0).is_some() && a1.checked_add(l1).is_some());
        assert!(l0.checked_add(l1) == Some(expected));
        assert!(expected <= (u32::MAX as u64));
    }
}

/// Proves `DmaBufIoCtx` never allows `REQ_DMABUF` acquisition after
/// `invalidate_mappings` or `kill`, and never drops a live map while
/// `inflight_refs > 0` (zero `kani::assume`).
#[kani::proof]
fn kani_p2p_fsm_no_use_after_invalidate_or_dead() {
    let size_pages: u16 = kani::any();
    let size = u64::from(size_pages) * NVME_CTRL_PAGE_SIZE;
    let dma_addr: u64 = 0x1000_0000;
    let mut ctx = DmaBufIoCtx::new(1, size, DmaDirection::Bidirectional);
    let sg = [SgEntry {
        dma_addr,
        len: size,
    }];
    if ctx.create_map(&sg).is_ok() {
        assert!(ctx.invariant_holds());
        if let Ok(tok) = ctx.acquire_req(0, IO_REGBUF_IMPORT_ALLOW_DMABUF, 0, NVME_CTRL_PAGE_SIZE) {
            let unmapped_now = ctx.invalidate_mappings();
            assert!(unmapped_now == Ok(false));
            assert!(ctx.state == DmaBufIoState::Invalidating);
            assert!(ctx.invariant_holds());
            assert!(
                ctx.acquire_req(0, IO_REGBUF_IMPORT_ALLOW_DMABUF, 0, NVME_CTRL_PAGE_SIZE)
                    .is_err()
            );
            let _ = ctx.release_req(tok);
            assert!(ctx.state == DmaBufIoState::Unmapped);
            assert!(ctx.invariant_holds());
        }
        let _ = ctx.kill();
        assert!(ctx.state == DmaBufIoState::Dead);
        assert!(ctx.create_map(&sg).is_err());
        assert!(
            ctx.acquire_req(0, IO_REGBUF_IMPORT_ALLOW_DMABUF, 0, NVME_CTRL_PAGE_SIZE)
                .is_err()
        );
    }
}

/// Proves `evaluate_p2p_route` strictly denies direct P2P when `AMD-Vi` is
/// absent, in passthrough mode, missing DMA remapping, fault-quarantined, or
/// when ACS is absent on a cross-domain link (zero `kani::assume`).
#[kani::proof]
fn kani_acs_amdvi_passthrough_and_quarantine_fail_closed() {
    let acs_present: bool = kani::any();
    let cap: u16 = kani::any();
    let ctrl: u16 = kani::any();
    let iommu_present: bool = kani::any();
    let passthrough: bool = kani::any();
    let dma_remapping: bool = kani::any();
    let int_remapping: bool = kani::any();
    let fault_quarantined: bool = kani::any();
    let same_domain: bool = kani::any();

    let src = PciBdf {
        domain: 0,
        bus: 1,
        dev: 0,
        func: 0,
    };
    let dst = PciBdf {
        domain: 0,
        bus: 4,
        dev: 0,
        func: 0,
    };
    let port = AcsPortState {
        acs_present,
        cap,
        ctrl,
    };
    let iommu = AmdViDomainState {
        iommu_present,
        passthrough,
        dma_remapping,
        int_remapping,
        fault_quarantined,
        same_domain,
    };
    let decision = evaluate_p2p_route(src, dst, &[port], iommu);
    if !iommu_present || passthrough || !dma_remapping || fault_quarantined {
        assert!(decision == P2pRouteDecision::QuarantineDenied);
    }
    if !acs_present && !same_domain {
        assert!(decision == P2pRouteDecision::QuarantineDenied);
    }
    if decision == P2pRouteDecision::AllowDirectP2p {
        assert!(
            iommu_present && !passthrough && dma_remapping && !fault_quarantined && acs_present
        );
    }
}

/// Proves container VRAM quota accounting never overflows or exceeds quota and
/// `SCM_RIGHTS` P2P transfers fail closed on denied IOMMU decisions or revoked
/// grants (zero `kani::assume`).
#[kani::proof]
fn kani_container_vram_quota_and_scm_rights_fail_closed() {
    let quota: u64 = kani::any();
    let used: u64 = kani::any();
    let size: u64 = kani::any();
    let revoked_s: bool = kani::any();
    let revoked_r: bool = kani::any();
    let route_raw: u8 = kani::any();
    let route = match route_raw % 3 {
        0 => P2pRouteDecision::AllowDirectP2p,
        1 => P2pRouteDecision::ForceHostBounce,
        _ => P2pRouteDecision::QuarantineDenied,
    };
    let gpu = PciBdf {
        domain: 0,
        bus: 1,
        dev: 0,
        func: 0,
    };
    let nvme = PciBdf {
        domain: 0,
        bus: 4,
        dev: 0,
        func: 0,
    };
    let sender = ContainerCdiGrant {
        container_id: 1,
        allowed_gpu: gpu,
        allowed_nvme: nvme,
        vram_quota_bytes: quota,
        vram_used_bytes: 0,
        allow_p2p: true,
        allow_scm_rights_export: true,
        revoked: revoked_s,
    };
    let receiver = ContainerCdiGrant {
        container_id: 2,
        allowed_gpu: gpu,
        allowed_nvme: nvme,
        vram_quota_bytes: quota,
        vram_used_bytes: used,
        allow_p2p: true,
        allow_scm_rights_export: false,
        revoked: revoked_r,
    };
    let xfer = ScmRightsTransfer {
        dmabuf_id: 9,
        size_bytes: size,
        sender_id: 1,
        receiver_id: 2,
        src_gpu: gpu,
        target_nvme: nvme,
    };
    if validate_scm_rights_p2p_transfer(&sender, &receiver, &xfer, route).is_ok() {
        assert!(!revoked_s && !revoked_r);
        assert!(route == P2pRouteDecision::AllowDirectP2p);
        assert!(size > 0 && size <= (u32::MAX as u64) && size % NVME_CTRL_PAGE_SIZE == 0);
        assert!(used.checked_add(size).is_some());
        assert!(used + size <= quota);
    }
}
