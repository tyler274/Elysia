//! Zero-`kani::assume` bounded proofs for `elysia-uefi::hw_safeguards`.

use crate::hw_safeguards::{
    UEFI_MAX_GOP_DIM, UEFI_MAX_GOP_FB_BYTES, UEFI_MMIO_POISON_U64, UEFI_PAGE_SIZE,
    validate_gop_framebuffer, validate_uefi_phys_range,
};

#[kani::proof]
fn kani_uefi_phys_range_overflow_and_poison_free() {
    let base: u64 = kani::any();
    let pages: u64 = kani::any();
    if let Ok(size) = validate_uefi_phys_range(base, pages) {
        assert_ne!(base, UEFI_MMIO_POISON_U64);
        assert_ne!(pages, UEFI_MMIO_POISON_U64);
        assert!(pages > 0);
        assert_eq!(base & (UEFI_PAGE_SIZE - 1), 0);
        assert_eq!(pages.checked_mul(UEFI_PAGE_SIZE), Some(size));
        assert!(base.checked_add(size).is_some());
    }
}

#[kani::proof]
fn kani_uefi_gop_framebuffer_bounds_and_poison_free() {
    let fb_base: u64 = kani::any();
    let fb_size: u64 = kani::any();
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let ppsl: u32 = kani::any();
    let bpp: u32 = kani::any();
    if let Ok(needed) = validate_gop_framebuffer(fb_base, fb_size, width, height, ppsl, bpp) {
        assert!(fb_base > 0 && fb_base != UEFI_MMIO_POISON_U64);
        assert!(fb_size > 0 && fb_size <= UEFI_MAX_GOP_FB_BYTES);
        assert!(width > 0 && width <= UEFI_MAX_GOP_DIM);
        assert!(height > 0 && height <= UEFI_MAX_GOP_DIM);
        assert!(ppsl >= width);
        assert!(needed <= fb_size);
        assert!(fb_base.checked_add(fb_size).is_some());
    }
}
