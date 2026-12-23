// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani CBMC proofs for `elysian-uring74-dmabuf`.

use crate::uring74::dmabuf_nvme::{
    IommuAperture, MAX_NVME_P2P_BYTES, NVME_PAGE_SIZE, P2pSegment, validate_nvme_p2p_sg,
};
use crate::uring74::ring_close::{ClosePhase, SyncCloseRing};
use crate::uring74::vsock_hint::VsockRxHintController;

#[kani::proof]
fn kani_p2p_single_segment_bounds() {
    let ap = IommuAperture {
        base: kani::any(),
        end: kani::any(),
    };
    let seg = P2pSegment {
        iova: kani::any(),
        len: kani::any(),
        buf_id: kani::any(),
    };
    let res = validate_nvme_p2p_sg(&[seg], ap, NVME_PAGE_SIZE);
    if let Ok(plan) = res {
        assert_eq!(plan.segment_count, 1);
        assert!(plan.total_bytes > 0 && plan.total_bytes <= MAX_NVME_P2P_BYTES);
        assert!(seg.iova.checked_add(seg.len).is_some());
        assert!(seg.iova >= ap.base && seg.iova + seg.len <= ap.end);
        assert!(seg.iova.is_multiple_of(NVME_PAGE_SIZE));
        assert!(seg.len.is_multiple_of(NVME_PAGE_SIZE));
    }
}

#[kani::proof]
fn kani_p2p_two_segments_are_disjoint() {
    let ap = IommuAperture {
        base: 0x1000_0000,
        end: 0x2000_0000,
    };
    let a = P2pSegment {
        iova: kani::any(),
        len: kani::any(),
        buf_id: 1,
    };
    let b = P2pSegment {
        iova: kani::any(),
        len: kani::any(),
        buf_id: 2,
    };
    if let Ok(plan) = validate_nvme_p2p_sg(&[a, b], ap, NVME_PAGE_SIZE) {
        assert!(!a.overlaps(b));
        assert_eq!(plan.total_bytes, a.len + b.len);
        assert!(plan.total_bytes <= MAX_NVME_P2P_BYTES);
    }
}

#[kani::proof]
fn kani_sync_close_lifecycle() {
    let ring = SyncCloseRing::new(1);
    assert_eq!(ring.try_submit(), Ok(1));
    assert_eq!(ring.begin_close(), (ClosePhase::Closing, 1));
    assert!(ring.try_submit().is_err());
    assert!(ring.try_reclaim().is_err());
    assert_eq!(ring.complete_one(), Ok((ClosePhase::Closed, 0)));
    assert_eq!(ring.try_reclaim(), Ok(()));
}

#[kani::proof]
fn kani_vsock_hint_never_exceeds_max() {
    let max_c: u32 = kani::any();
    let wm: u32 = kani::any();
    let take: u32 = kani::any();
    let add: u32 = kani::any();
    if let Ok(mut ctrl) = VsockRxHintController::new(max_c, wm) {
        let _ = ctrl.consume(take);
        assert!(ctrl.available() <= ctrl.max_credits());
        let _ = ctrl.replenish(add);
        assert!(ctrl.available() <= ctrl.max_credits());
    }
}
