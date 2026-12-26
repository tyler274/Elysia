//! Zero-`kani::assume` Kani verification harnesses for Batch-1 hoisted
//! `elysia-ostd` primitives (`MmioRegion::{read,write}_bytes`, `MmioArray`).

use crate::mmio::{MmioArray, MmioRegion};

#[kani::proof]
#[kani::unwind(4)]
fn kani_mmio_bytes_bounds_checked() {
    let mut backing = [0u64; 2];
    // SAFETY: `backing` outlives `r` and is accessed single-threaded in this proof.
    let r = unsafe { MmioRegion::from_ptr(backing.as_mut_ptr().cast(), 16) };
    let offset: usize = kani::any();
    let mut buf = [0u8; 2];
    let res = r.read_bytes(offset, &mut buf);
    let valid = offset.checked_add(2).is_some_and(|end| end <= 16);
    assert!(res.is_ok() == valid);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_mmio_zero_bytes_bounds_checked() {
    let mut backing = [0xFFFF_FFFF_FFFF_FFFFu64; 2];
    // SAFETY: `backing` outlives `r` and is accessed single-threaded in this proof.
    let r = unsafe { MmioRegion::from_ptr(backing.as_mut_ptr().cast(), 16) };
    let offset: usize = kani::any();
    let res = r.zero_bytes(offset, 2);
    let valid = offset.checked_add(2).is_some_and(|end| end <= 16);
    assert!(res.is_ok() == valid);
}

#[kani::proof]
fn kani_mmio_array_stride_alignment_and_bounds() {
    let mut backing = [0u64; 4];
    // SAFETY: `backing` outlives `r` and is accessed single-threaded in this proof.
    let r = unsafe { MmioRegion::from_ptr(backing.as_mut_ptr().cast(), 32) };
    let base: usize = kani::any();
    let count: usize = kani::any();
    let stride: usize = kani::any();
    let idx: usize = kani::any();
    if let Ok(arr) = MmioArray::<u32>::new(r, base, count, stride) {
        if arr.read(idx).is_ok() {
            assert!(idx < count);
            assert!(stride >= 4 && stride % 4 == 0);
        } else {
            assert!(idx >= count);
        }
    }
}

#[kani::proof]
fn kani_mmio_bar_window_and_poison_guards() {
    use crate::mmio::{MMIO_POISON_U32, MMIO_POISON_U64, check_mmio_bar_window};

    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let limit: u64 = kani::any();
    if check_mmio_bar_window(base, len, limit) {
        assert!(base != 0);
        assert!(base != MMIO_POISON_U32 as u64);
        assert!(base != MMIO_POISON_U64);
        assert!(len > 0);
        assert!(base.checked_add(len).is_some_and(|end| end <= limit));
    }
}

#[kani::proof]
fn kani_uaccess_result_from_status_exact() {
    use crate::uaccess_fixup::UAccessResult;

    let raw: u64 = kani::any();
    match UAccessResult::from_status(raw) {
        Some(UAccessResult::Ok) => assert_eq!(raw, 0),
        Some(UAccessResult::AbortDenied) => assert_eq!(raw, 1),
        Some(UAccessResult::AbortDeferred) => assert_eq!(raw, 2),
        None => assert!(raw > 2),
    }
}
