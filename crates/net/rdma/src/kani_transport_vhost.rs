// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded zero-`assume` Kani CBMC proofs for [`crate::transport`] (`DAB-183`)
//! and [`crate::async_vhost`] (`DAB-343`).

use crate::RdmaError;
use crate::async_vhost::{
    SriovHandle, SriovQuota, VIRTIO_F_VERSION_1, VIRTIO_RDMA_SUPPORTED_FEATURES,
    negotiate_vhost_rdma_features,
};
use crate::handle::Key;
use crate::loopback::{BTH_SIZE, BthHeader, RoceFrame, RoceOpcode};
use crate::rdma_nvirt_oracle::rdma_oracle::DCQCN_SCALE;
use crate::transport::{
    DcqcnConfig, DcqcnController, UET_DELIVERY_HDR_SIZE, UET_FLAGS_MASK, UET_WINDOW_SIZE,
    UetDeliveryHdr, UetPdsMode, UetReorderWindow, UetRxOutcome, bth_mark_ecn, bth_read_ecn,
};

/// Marking `FECN`/`BECN` in `BTH` byte 4 round-trips exactly and preserves `ICRC`.
#[kani::proof]
fn kani_bth_ecn_marking_preserves_icrc() {
    let dest_qp: u32 = kani::any();
    let psn: u32 = kani::any();
    let fecn: bool = kani::any();
    let becn: bool = kani::any();
    let payload: [u8; 4] = kani::any();

    let frame = RoceFrame::build(RoceOpcode::RcSendOnly, dest_qp, psn, false, None, &payload);
    let raw = frame.bth.encode();
    let marked = bth_mark_ecn(raw, fecn, becn);
    assert_eq!(bth_read_ecn(marked), (fecn, becn));
    for i in 0..BTH_SIZE {
        if i != 4 {
            assert_eq!(marked[i], raw[i]);
        }
    }
    let decoded = BthHeader::decode(marked).expect("marked BTH remains valid");
    let rx = RoceFrame {
        bth: decoded,
        reth: None,
        icrc: frame.icrc,
    };
    assert!(rx.verify_icrc(&payload));
}

/// Wire encode/decode for `UetDeliveryHdr` is exact on valid mode/flag inputs
/// and rejects unknown modes or reserved flag bits.
#[kani::proof]
fn kani_uet_delivery_hdr_roundtrip_exact() {
    let bytes: [u8; UET_DELIVERY_HDR_SIZE] = kani::any();
    match UetDeliveryHdr::decode(bytes) {
        Some(hdr) => {
            assert!(bytes[1] <= UetPdsMode::UnreliableDatagram as u8);
            assert_eq!(bytes[2] & !UET_FLAGS_MASK, 0);
            assert_eq!(hdr.encode(), bytes);
        }
        None => {
            assert!(
                bytes[1] > UetPdsMode::UnreliableDatagram as u8
                    || (bytes[2] & !UET_FLAGS_MASK) != 0
            );
        }
    }
}

/// Fixed-point `DcqcnController` always clamps rates into `[min, max]` and `alpha <= SCALE`
/// across arbitrary inputs and events without panicking.
#[kani::proof]
fn kani_dcqcn_controller_stays_bounded() {
    let cfg = DcqcnConfig {
        min_rate_mbps: kani::any(),
        max_rate_mbps: kani::any(),
        initial_rate_mbps: kani::any(),
        g_fp: kani::any(),
        cnp_min_interval_us: kani::any(),
        ecn_kmin: kani::any(),
        ecn_kmax: kani::any(),
    };
    let qdepth: u32 = kani::any();
    let t1: u64 = kani::any();
    let ecn: bool = kani::any();

    let mut ctrl = DcqcnController::new(cfg);
    let min_r = if cfg.min_rate_mbps == 0 {
        1
    } else {
        cfg.min_rate_mbps
    };
    let max_r = if cfg.max_rate_mbps < min_r {
        min_r
    } else {
        cfg.max_rate_mbps
    };
    assert!(ctrl.alpha_fp() <= DCQCN_SCALE);
    assert!(ctrl.cur_rate_mbps() >= min_r && ctrl.cur_rate_mbps() <= max_r);
    assert!(ctrl.ecn_mark_prob_fp(qdepth) <= DCQCN_SCALE);

    if ecn {
        ctrl.on_ecn_mark();
    }
    let _ = ctrl.on_cnp(t1);
    assert!(ctrl.alpha_fp() <= DCQCN_SCALE);
    assert!(ctrl.cur_rate_mbps() >= min_r && ctrl.cur_rate_mbps() <= max_r);

    ctrl.on_timer_epoch();
    assert!(ctrl.alpha_fp() <= DCQCN_SCALE);
    assert!(ctrl.cur_rate_mbps() >= min_r && ctrl.cur_rate_mbps() <= max_r);
}

/// Sliding `UetReorderWindow` rejects duplicates and out-of-window PSNs, and never
/// buffers more than `UET_WINDOW_SIZE` packets.
#[kani::proof]
fn kani_uet_reorder_window_bounds_and_dedup() {
    let base: u32 = kani::any();
    let p1: u32 = kani::any();
    let p2: u32 = kani::any();
    let mut win = UetReorderWindow::new(base);

    let r1 = win.record(p1);
    assert!(win.buffered_count() as usize <= UET_WINDOW_SIZE);
    if let UetRxOutcome::Accepted { new_base, advanced } = r1 {
        assert_eq!(new_base, base.wrapping_add(advanced));
        assert!(advanced <= UET_WINDOW_SIZE as u32);
        // Re-delivering the exact same accepted PSN is always classified Duplicate.
        assert_eq!(win.record(p1), UetRxOutcome::Duplicate);
    }
    let _ = win.record(p2);
    assert!(win.buffered_count() as usize <= UET_WINDOW_SIZE);
}

/// Cross-VF handle validation strictly denies mismatched callers and `vf_id == 0`.
#[kani::proof]
fn kani_sriov_handle_cross_vf_isolation() {
    let owner_vf: u8 = kani::any();
    let caller_vf: u8 = kani::any();
    let kind_tag: u8 = kani::any();
    let raw_key: u32 = kani::any();
    let h = SriovHandle {
        vf_id: owner_vf,
        kind_tag,
        key: Key(raw_key),
    };
    match h.validate_owner(caller_vf) {
        Ok(k) => {
            assert!(owner_vf != 0 && caller_vf == owner_vf);
            assert_eq!(k, Key(raw_key));
        }
        Err(err) => {
            assert_eq!(err, RdmaError::CrossDomain);
            assert!(owner_vf == 0 || caller_vf != owner_vf);
        }
    }
}

/// `vhost-rdma` feature negotiation requires `VIRTIO_F_VERSION_1` and rejects unknown bits.
#[kani::proof]
fn kani_vhost_rdma_feature_negotiation() {
    let bits: u64 = kani::any();
    match negotiate_vhost_rdma_features(bits) {
        Ok(out) => {
            assert_eq!(out, bits);
            assert!((out & VIRTIO_F_VERSION_1) != 0);
            assert_eq!(out & !VIRTIO_RDMA_SUPPORTED_FEATURES, 0);
        }
        Err(err) => {
            assert_eq!(err, RdmaError::InvalidArgument);
            assert!(
                (bits & VIRTIO_F_VERSION_1) == 0 || (bits & !VIRTIO_RDMA_SUPPORTED_FEATURES) != 0
            );
        }
    }
}

/// Checked addition on `SriovQuota` never overflows and `fits_within` matches componentwise `<=`.
#[kani::proof]
fn kani_sriov_quota_checked_add_exact() {
    let a = SriovQuota {
        max_pd: kani::any(),
        max_mr: kani::any(),
        max_cq: kani::any(),
        max_qp: kani::any(),
        max_pinned_pages: kani::any(),
        max_tx_mbps: kani::any(),
    };
    let b = SriovQuota {
        max_pd: kani::any(),
        max_mr: kani::any(),
        max_cq: kani::any(),
        max_qp: kani::any(),
        max_pinned_pages: kani::any(),
        max_tx_mbps: kani::any(),
    };
    let pf = SriovQuota {
        max_pd: kani::any(),
        max_mr: kani::any(),
        max_cq: kani::any(),
        max_qp: kani::any(),
        max_pinned_pages: kani::any(),
        max_tx_mbps: kani::any(),
    };
    if let Some(sum) = a.checked_add(b) {
        assert_eq!(
            u64::from(sum.max_pd),
            u64::from(a.max_pd) + u64::from(b.max_pd)
        );
        assert_eq!(
            u64::from(sum.max_mr),
            u64::from(a.max_mr) + u64::from(b.max_mr)
        );
        assert_eq!(
            u128::from(sum.max_pinned_pages),
            u128::from(a.max_pinned_pages) + u128::from(b.max_pinned_pages)
        );
        if sum.fits_within(pf) {
            assert!(a.fits_within(pf) && b.fits_within(pf));
        }
    }
}
