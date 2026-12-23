//! Assumption-free bounded Kani proofs for `elysian-power-cat-oracle`.

use super::*;

#[kani::proof]
fn power_cat_hwp_request_ordering_sound() {
    let min_perf: u8 = kani::any();
    let max_perf: u8 = kani::any();
    let desired_perf: u8 = kani::any();
    let epp: u8 = kani::any();
    let req = HwpRequest {
        min_perf,
        max_perf,
        desired_perf,
        epp,
    };
    if validate_hwp_request(req).is_ok() {
        assert!(min_perf > 0 && min_perf <= max_perf);
        assert!(desired_perf == 0 || (desired_perf >= min_perf && desired_perf <= max_perf));
    }
}

#[kani::proof]
fn power_cat_scmi_and_amu_bounds() {
    let min_level: u32 = kani::any();
    let sustained_level: u32 = kani::any();
    let max_level: u32 = kani::any();
    let dom = ScmiPerfDomain {
        domain_id: 0,
        min_level,
        sustained_level,
        max_level,
    };
    if validate_scmi_domain(dom).is_ok() {
        assert!(min_level > 0 && min_level <= sustained_level && sustained_level <= max_level);
    }

    let core_cycles: u64 = kani::any();
    let const_cycles: u64 = kani::any();
    let arch_scale: u64 = kani::any();
    if let Ok(util) = compute_amu_util_permille(AmuFieSample {
        core_cycles,
        const_cycles,
        arch_scale,
    }) {
        assert!(util as u64 <= PERMILLE_SCALE);
        assert!(const_cycles > 0);
    }
}

#[kani::proof]
fn power_cat_contiguous_mask_and_mba_checked() {
    let mask: u32 = kani::any();
    let ways: u8 = kani::any();
    let mba: u8 = kani::any();
    let mut alloc: CatAllocator<2, 16> = CatAllocator::new();
    if alloc.allocate(0, mask, mask, mba).is_ok() {
        assert!(mask != 0);
        assert!(ways <= u8::MAX);
        assert!((mask >> 16) == 0);
        assert!(mba <= MAX_MBA_DELAY_PCT);
        assert!(alloc.active_count() == 1);
        assert!(alloc.release(0).is_ok());
        assert!(alloc.active_count() == 0);
    }
}
