//! Bounded Kani CBMC harnesses for `cpufreq-amd`.
//!
//! Written with zero `kani::assume` / `kani::any_where` escapes.

use crate::cat_mba::{
    CatMbaError, HW_POISON_U32, HW_POISON_U64, L3CatCaps, MAX_CLOS_IDS, MAX_L3_CAT_WAY_BITS,
    MBA_MAX_THROTTLE_PCT, PQR_ASSOC_RMID_MASK, decode_pqr_assoc, encode_pqr_assoc,
    is_contiguous_nonzero_mask, validate_msr_read,
};
use crate::cppc::{AmdCppcCap1, AmdCppcReq, AmdCppcReq2, freq_to_perf, perf_to_freq};
use crate::epp::{AmdCpuCoreType, epp_values_for_soc};
use crate::hfi::{
    AMD_HETERO_RANKING_TABLE_MAX_VER, AMD_HETERO_RANKING_TABLE_MIN_VER, hfi_apic_enabled,
    parse_amd_hfi_class_cap, parse_amd_hfi_header,
};
use crate::x3d_cas::{AmdX3dMode, CAS_X3D_MODE_BIAS, CasCoreInfo, cas_effective_rank};

#[kani::proof]
fn amd_cppc_cap1_and_req_roundtrip() {
    let raw_cap: u64 = kani::any();
    let cap = AmdCppcCap1::decode(raw_cap);
    assert!(AmdCppcCap1::decode(cap.encode()) == cap);
    if cap.validate().is_ok() {
        assert!(cap.lowest_perf <= cap.lowest_nonlinear_perf);
        assert!(cap.lowest_nonlinear_perf <= cap.nominal_perf);
        assert!(cap.nominal_perf <= cap.highest_perf);
        assert!(cap.nominal_perf > 0 && cap.highest_perf > 0);
    }

    let raw_req: u64 = kani::any();
    let req = AmdCppcReq::decode(raw_req);
    assert!(AmdCppcReq::decode(req.encode()) == req);
    if cap.validate().is_ok() {
        let clamped = req.clamp_to(cap);
        assert!(clamped.validate_against(cap).is_ok());
    }
}

#[kani::proof]
fn amd_cppc_req2_floor_perf_roundtrip() {
    let prev: u64 = kani::any();
    let floor: u8 = kani::any();
    let encoded = (AmdCppcReq2 { floor_perf: floor }).encode_with_prev(prev);
    assert!(AmdCppcReq2::decode(encoded).floor_perf == floor);
    assert!((encoded & !0xFFu64) == (prev & !0xFFu64));
}

#[kani::proof]
fn amd_freq_perf_conversion_bounded_and_no_panic() {
    let cap = AmdCppcCap1::decode(kani::any());
    let nom_freq: u32 = kani::any();
    let target: u32 = kani::any();
    if let Ok(perf) = freq_to_perf(cap, nom_freq, target) {
        assert!(perf >= cap.lowest_perf && perf <= cap.highest_perf);
        assert!(perf_to_freq(cap, nom_freq, perf).is_ok());
    }
}

#[kani::proof]
fn amd_zen6_epp_lookup_bounded_and_monotonic() {
    let family: u8 = kani::any();
    let model: u8 = kani::any();
    let core_type = match kani::any::<u8>() % 4 {
        0 => AmdCpuCoreType::Any,
        1 => AmdCpuCoreType::Performance,
        2 => AmdCpuCoreType::Efficiency,
        _ => AmdCpuCoreType::LowPower,
    };
    let row = epp_values_for_soc(family, model, core_type);
    assert!(row.is_monotonic());
}

#[kani::proof]
fn amd_x3d_mode_and_cas_rank_no_overflow() {
    let core = CasCoreInfo {
        cpu_id: kani::any(),
        prefcore_ranking: kani::any(),
        has_vcache: kani::any(),
        online: kani::any(),
    };
    let mode = if kani::any::<bool>() {
        AmdX3dMode::Cache
    } else {
        AmdX3dMode::Frequency
    };
    let rank = cas_effective_rank(core, mode);
    if !core.online {
        assert!(rank == 0);
    } else {
        assert!(rank <= CAS_X3D_MODE_BIAS + u8::MAX as u16);
    }
}

#[kani::proof]
fn amd_hfi_header_and_bitmap_fail_closed() {
    let buf: [u8; 36] = kani::any();
    if let Ok(hdr) = parse_amd_hfi_header(&buf) {
        assert!(hdr.version_number >= AMD_HETERO_RANKING_TABLE_MIN_VER);
        assert!(hdr.version_number <= AMD_HETERO_RANKING_TABLE_MAX_VER);
        let _ = hfi_apic_enabled(&buf, hdr, kani::any::<u8>() as u32);
        let _ = parse_amd_hfi_class_cap(
            &buf,
            hdr,
            kani::any::<u8>() as usize,
            kani::any::<u8>() as usize,
        );
    }
}

#[kani::proof]
fn amd_cat_mask_contiguous_and_bounded() {
    let mask: u64 = kani::any();
    let cbm_len: u32 = kani::any();
    let ok = is_contiguous_nonzero_mask(mask, cbm_len);
    if ok {
        assert!(cbm_len >= 1 && cbm_len <= MAX_L3_CAT_WAY_BITS);
        assert!(mask != 0 && mask != HW_POISON_U64);
        assert!((mask & !((1u64 << cbm_len) - 1)) == 0);
        let shifted = mask >> mask.trailing_zeros();
        assert!((shifted + 1).is_power_of_two());
    }
}

#[kani::proof]
fn amd_cat_cdp_mba_and_poison_fail_closed() {
    let eax: u32 = kani::any();
    let edx: u32 = kani::any();
    let cdp: bool = kani::any();
    let mba: bool = kani::any();
    let mba_max: u8 = kani::any();
    assert!(validate_msr_read(HW_POISON_U64) == Err(CatMbaError::HardwarePoison));
    if let Ok(caps) = L3CatCaps::parse(eax, edx, cdp, mba, mba_max) {
        assert!(eax != HW_POISON_U32 && edx != HW_POISON_U32);
        assert!(caps.cbm_len >= 1 && caps.cbm_len <= MAX_L3_CAT_WAY_BITS);
        assert!(caps.clos_count >= 1 && caps.clos_count <= MAX_CLOS_IDS);
        let req_pct: u8 = kani::any();
        match caps.clamp_mba_throttle(req_pct) {
            Ok(pct) => {
                assert!(mba);
                assert!(pct <= caps.mba_max_throttle_pct);
                assert!(pct <= MBA_MAX_THROTTLE_PCT);
            }
            Err(CatMbaError::MbaUnsupported) => assert!(!mba),
            Err(_) => unreachable!(),
        }
    }
}

#[kani::proof]
fn amd_pqr_assoc_roundtrip_and_poison_rejected() {
    let rmid: u32 = kani::any();
    let clos_id: u16 = kani::any();
    let clos_count: u16 = kani::any();
    assert!(decode_pqr_assoc(HW_POISON_U64, 16) == Err(CatMbaError::HardwarePoison));
    if let Ok(raw) = encode_pqr_assoc(rmid, clos_id, clos_count) {
        assert!(rmid <= PQR_ASSOC_RMID_MASK);
        assert!(clos_count >= 1 && clos_count <= MAX_CLOS_IDS);
        assert!(clos_id < clos_count);
        assert!(decode_pqr_assoc(raw, clos_count) == Ok((rmid, clos_id)));
    }
}
