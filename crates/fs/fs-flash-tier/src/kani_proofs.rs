// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-`kani::assume` bounded model-checking proofs for `fs-flash-tier`.

use crate::arc_mglru::AtomicPressureBudget;
use crate::flash_geometry::{
    FLASH_ASHIFT_FLOOR, FLASH_ASHIFT_MAX, MMIO_POISON_U8, MMIO_POISON_U16, MMIO_POISON_U64,
    NVME_NSFEAT_OPTPERF, NvmeFlashGeometry,
};
use crate::p2p_stream::{
    BounceReason, P2pDirection, P2pExtent, P2pRouteCaps, plan_p2p_extent, validate_cow_extent,
};

#[kani::proof]
fn kani_auto_shift_enforces_floor_and_cap() {
    let lbads: u8 = kani::any();
    let npwg_raw: u16 = kani::any();
    let nsfeat: u8 = kani::any();

    match NvmeFlashGeometry::from_identify_ns(lbads, npwg_raw, nsfeat) {
        Ok(geo) => {
            assert!(lbads != MMIO_POISON_U8 && nsfeat != MMIO_POISON_U8);
            if (nsfeat & NVME_NSFEAT_OPTPERF) != 0 {
                assert!(npwg_raw != MMIO_POISON_U16);
            }
            let shift = geo.auto_shift().expect("validated geometry has shift");
            assert!(shift >= FLASH_ASHIFT_FLOOR && shift <= FLASH_ASHIFT_MAX);
        }
        Err(_) => {}
    }
}

#[kani::proof]
fn kani_lba_roundtrip_and_overflow_safe() {
    let lba: u32 = kani::any();
    let geo = NvmeFlashGeometry::NATIVE_4K;
    let bytes = geo
        .checked_lba_to_bytes(lba as u64)
        .expect("u32 * 4096 cannot overflow u64");
    if lba > 0 {
        assert_eq!(geo.checked_bytes_to_lba(bytes), Ok(lba as u64));
    }
    assert!(geo.checked_bytes_to_lba(MMIO_POISON_U64).is_err());
    assert!(geo.checked_lba_to_bytes(MMIO_POISON_U64).is_err());
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_pressure_budget_pin_never_exceeds_resident() {
    let cap: u16 = kani::any();
    let res: u16 = kani::any();
    let pin: u16 = kani::any();
    let floor: u16 = kani::any();
    let budget = AtomicPressureBudget::new(cap as u32);
    let _ = budget.try_reserve_resident(res as u32);
    let _ = budget.try_acquire_pin(pin as u32);
    let (r, p) = budget.snapshot();
    assert!(p <= r && r <= cap as u32);
    let recl = budget.reclaimable_above(floor as u32);
    assert!(recl <= r.saturating_sub(p));
}

#[kani::proof]
fn kani_p2p_planner_fails_closed_without_isolation() {
    let lba_start: u64 = kani::any();
    let byte_len: u64 = kani::any();
    let tx_epoch: u64 = kani::any();
    let acs: bool = kani::any();
    let iommu: bool = kani::any();
    let max_bytes: u64 = kani::any();

    let ext = P2pExtent {
        lba_start,
        byte_len,
        tx_epoch,
        compressed: false,
        encrypted: false,
        snapshotted: false,
        parity_stripe: false,
    };
    let caps = P2pRouteCaps {
        iommu_isolated: iommu,
        acs_verified: acs,
        inline_checksum: true,
        gpu_checksum: false,
        max_transfer_bytes: max_bytes,
    };
    let plan = plan_p2p_extent(
        P2pDirection::NvmeToGpu,
        ext,
        NvmeFlashGeometry::NATIVE_4K,
        caps,
    );
    if !acs || !iommu {
        assert!(!plan.is_direct_p2p());
    }
    if max_bytes == 0
        || max_bytes == MMIO_POISON_U64
        || byte_len == 0
        || byte_len == MMIO_POISON_U64
    {
        assert_eq!(plan.bounce_reason, Some(BounceReason::InvalidHardwareState));
    }
}

#[kani::proof]
fn kani_cow_extent_enforces_epoch_and_disjointness() {
    let geo = NvmeFlashGeometry::NATIVE_4K;
    let s_lba: u16 = kani::any();
    let s_len: u16 = kani::any();
    let s_tx: u16 = kani::any();
    let d_lba: u16 = kani::any();
    let d_len: u16 = kani::any();
    let d_tx: u16 = kani::any();

    let src = P2pExtent {
        lba_start: s_lba as u64,
        byte_len: (s_len as u64) * 4096,
        tx_epoch: s_tx as u64,
        compressed: false,
        encrypted: false,
        snapshotted: true,
        parity_stripe: false,
    };
    let dst = P2pExtent {
        lba_start: d_lba as u64,
        byte_len: (d_len as u64) * 4096,
        tx_epoch: d_tx as u64,
        compressed: false,
        encrypted: false,
        snapshotted: false,
        parity_stripe: false,
    };
    if validate_cow_extent(&src, &dst, geo).is_ok() {
        assert!(d_tx > s_tx);
        assert_eq!(src.overlaps(&dst, geo), Ok(false));
    }
}
