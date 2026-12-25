//! Zero-`kani::assume` bounded proofs for `drm-msm::hw_safeguards`.

use crate::hw_safeguards::{
    GmuHfiDescRaw, GmuHfiDescSnapshot, MSM_MAX_BO_BYTES, MSM_MAX_GMU_FW_BYTES, MSM_MMIO_POISON_U32,
    MSM_MMIO_POISON_U64, MSM_PAGE_ALIGN, MsmFencePollStatus, poll_msm_fence_bounded,
    validate_msm_bo_size,
};

#[kani::proof]
fn kani_msm_bo_size_overflow_free() {
    let w: u64 = kani::any();
    let h: u64 = kani::any();
    let align: u64 = kani::any();
    if let Ok(sz) = validate_msm_bo_size(w, h, align) {
        assert!(w > 0 && h > 0 && align > 0 && align.is_power_of_two());
        assert!(sz > 0 && sz <= MSM_MAX_BO_BYTES);
        assert!((sz & (align - 1)) == 0);
        assert!(sz >= w.checked_mul(h).unwrap());
    }
}

#[kani::proof]
fn kani_msm_gmu_snapshot_bounds_and_poison() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let seq: u32 = kani::any();
    let aper_base: u64 = kani::any();
    let aper_len: u64 = kani::any();
    if let Ok(snap) = GmuHfiDescSnapshot::capture_once(
        || {
            Some(GmuHfiDescRaw {
                base_addr: base,
                byte_len: len,
                seq,
            })
        },
        aper_base,
        aper_len,
    ) {
        assert!(
            aper_base != MSM_MMIO_POISON_U64 && aper_len > 0 && aper_len != MSM_MMIO_POISON_U64
        );
        assert!(base != MSM_MMIO_POISON_U64 && len > 0 && len <= MSM_MAX_GMU_FW_BYTES);
        assert!((snap.base_addr() & (MSM_PAGE_ALIGN - 1)) == 0);
        assert!(snap.seq() != MSM_MMIO_POISON_U32);
        let aper_end = aper_base.checked_add(aper_len).unwrap();
        let end = base.checked_add(len).unwrap();
        assert!(base >= aper_base && end <= aper_end);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_msm_fence_poll_bounded_and_poison() {
    let val: u32 = kani::any();
    let target: u32 = kani::any();
    let max_iters: u32 = if kani::any() { 0 } else { 3 };
    let st = poll_msm_fence_bounded(|| val, target, max_iters);
    if max_iters == 0 {
        assert_eq!(st, MsmFencePollStatus::TimedOut);
    } else if val == MSM_MMIO_POISON_U32 {
        assert_eq!(st, MsmFencePollStatus::Poisoned);
    } else if val >= target {
        assert_eq!(st, MsmFencePollStatus::Signaled(val));
    } else {
        assert_eq!(st, MsmFencePollStatus::TimedOut);
    }
}
