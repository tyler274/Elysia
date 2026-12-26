//! Zero-`kani::assume` bounded proofs for `drm-intel::hw_safeguards`.

use crate::hw_safeguards::{
    GucDescRaw, GucDescSnapshot, XE_MAX_BO_BYTES, XE_MAX_GUC_FW_BYTES, XE_MMIO_POISON_U32,
    XE_MMIO_POISON_U64, XE_PAGE_ALIGN, XeFencePollStatus, poll_xe_fence_bounded,
    validate_xe_bo_size,
};

#[kani::proof]
fn kani_xe_bo_size_overflow_free() {
    let w: u64 = kani::any();
    let h: u64 = kani::any();
    let align: u64 = kani::any();
    if let Ok(sz) = validate_xe_bo_size(w, h, align) {
        assert!(w > 0 && h > 0 && align > 0 && align.is_power_of_two());
        assert!(sz > 0 && sz <= XE_MAX_BO_BYTES);
        assert!((sz & (align - 1)) == 0);
        assert!(sz >= w.checked_mul(h).unwrap());
    }
}

#[kani::proof]
fn kani_xe_guc_snapshot_bounds_and_poison() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let seq: u32 = kani::any();
    let bar_base: u64 = kani::any();
    let bar_len: u64 = kani::any();
    if let Ok(snap) = GucDescSnapshot::capture_once(
        || {
            Some(GucDescRaw {
                base_addr: base,
                byte_len: len,
                seq,
            })
        },
        bar_base,
        bar_len,
    ) {
        assert!(bar_base != XE_MMIO_POISON_U64 && bar_len > 0 && bar_len != XE_MMIO_POISON_U64);
        assert!(base != XE_MMIO_POISON_U64 && len > 0 && len <= XE_MAX_GUC_FW_BYTES);
        assert!((snap.base_addr() & (XE_PAGE_ALIGN - 1)) == 0);
        assert!(snap.seq() != XE_MMIO_POISON_U32);
        let bar_end = bar_base.checked_add(bar_len).unwrap();
        let end = base.checked_add(len).unwrap();
        assert!(base >= bar_base && end <= bar_end);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_xe_fence_poll_bounded_and_poison() {
    let val: u32 = kani::any();
    let target: u32 = kani::any();
    let max_iters: u32 = if kani::any() { 0 } else { 3 };
    let st = poll_xe_fence_bounded(|| val, target, max_iters);
    if max_iters == 0 {
        assert_eq!(st, XeFencePollStatus::TimedOut);
    } else if val == XE_MMIO_POISON_U32 {
        assert_eq!(st, XeFencePollStatus::Poisoned);
    } else if val >= target {
        assert_eq!(st, XeFencePollStatus::Signaled(val));
    } else {
        assert_eq!(st, XeFencePollStatus::TimedOut);
    }
}
