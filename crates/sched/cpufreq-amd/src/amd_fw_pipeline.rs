//! Unified AMD Zen 5 / 9950X3D firmware stack pipeline integrating
//! `amd-pstate` CPPC caps/requests, `AMDI0101` dual-CCD 3D V-Cache preference,
//! and `AMDI0104` HFI ranking table bounds verification (`DAB-530`).

use crate::cppc::{AmdCppcCap1, AmdCppcError, AmdCppcReq};
use crate::hfi::{
    AmdHfiClassCap, AmdHfiError, AmdHfiHeader, parse_amd_hfi_class_cap, parse_amd_hfi_header,
};
use crate::x3d_cas::AmdX3dMode;

/// Preferred CCD identifier on dual-CCD AMD Ryzen 9 9950X3D systems.
pub const X3D_CCD0: u8 = 0;
/// Secondary CCD identifier on dual-CCD AMD Ryzen 9 9950X3D systems.
pub const X3D_CCD1: u8 = 1;

/// Maximum logical HFI capability entries validated in one bounded sweep.
pub const MAX_AMD_HFI_SWEEP_CLASSES: usize = 8;

/// Construct a hard-RT fixed-OPP `AmdCppcReq` (`min_perf == des_perf == max_perf`)
/// clamped strictly within `[cap.lowest_perf, cap.highest_perf]`.
pub const fn rt_pinned_cppc_req(
    cap: AmdCppcCap1,
    target_perf: u8,
) -> Result<AmdCppcReq, AmdCppcError> {
    if cap.validate().is_err() {
        return Err(AmdCppcError::InvalidCapabilities);
    }
    if target_perf < cap.lowest_perf || target_perf > cap.highest_perf {
        return Err(AmdCppcError::InvalidRequestBounds);
    }
    Ok(AmdCppcReq {
        max_perf: target_perf,
        min_perf: target_perf,
        des_perf: target_perf,
        epp: 0,
    })
}

/// Deterministic dual-CCD selector for `AMDI0101` 3D V-Cache (e.g. 9950X3D).
///
/// - Under [`AmdX3dMode::Cache`] (or when `workload_latency_sensitive == true`),
///   selects the V-Cache CCD if exactly one CCD has V-Cache.
/// - Under [`AmdX3dMode::Frequency`] for non-latency-sensitive throughput
///   workloads, selects the non-V-Cache frequency CCD if exactly one has V-Cache.
/// - Symmetric configurations deterministically tie-break to [`X3D_CCD0`].
#[must_use]
pub const fn select_x3d_ccd(
    mode: AmdX3dMode,
    ccd0_has_vcache: bool,
    ccd1_has_vcache: bool,
    workload_latency_sensitive: bool,
) -> u8 {
    if ccd0_has_vcache == ccd1_has_vcache {
        return X3D_CCD0;
    }
    let prefer_vcache = matches!(mode, AmdX3dMode::Cache) || workload_latency_sensitive;
    if prefer_vcache {
        if ccd0_has_vcache { X3D_CCD0 } else { X3D_CCD1 }
    } else if ccd0_has_vcache {
        X3D_CCD1
    } else {
        X3D_CCD0
    }
}

/// Validated AMD HFI ranking table summary parsed from PCC shared memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdHfiTableSummary {
    /// Parsed and bounds-checked HFI table header.
    pub header: AmdHfiHeader,
    /// Number of validated `(perf, eff)` class capability entries.
    pub validated_classes: usize,
    /// First validated class entry for `logical_cpu`, if any.
    pub primary_class: Option<AmdHfiClassCap>,
}

/// Parse an `AMDI0104` PCC shared-memory buffer and bounds-check every class
/// entry for `logical_cpu` up to [`MAX_AMD_HFI_SWEEP_CLASSES`].
pub fn parse_and_validate_hfi_table(
    shmem: &[u8],
    logical_cpu: usize,
) -> Result<AmdHfiTableSummary, AmdHfiError> {
    let header = parse_amd_hfi_header(shmem)?;
    let total_classes = (header.n_capabilities as usize).min(MAX_AMD_HFI_SWEEP_CLASSES);
    let mut primary = None;
    let mut c = 0usize;
    while c < total_classes {
        let cap = parse_amd_hfi_class_cap(shmem, header, c, logical_cpu)?;
        if c == 0 {
            primary = Some(cap);
        }
        c += 1;
    }
    Ok(AmdHfiTableSummary {
        header,
        validated_classes: total_classes,
        primary_class: primary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hfi::{AMD_HETERO_RANKING_TABLE_MIN_VER, PCC_SIGNATURE};

    fn sample_cap() -> AmdCppcCap1 {
        AmdCppcCap1 {
            lowest_perf: 16,
            lowest_nonlinear_perf: 64,
            nominal_perf: 140,
            highest_perf: 196,
            floor_perf_cnt: 0,
        }
    }

    #[test]
    fn rt_pinned_cppc_req_enforces_bounds_and_equality() {
        let cap = sample_cap();
        let req = rt_pinned_cppc_req(cap, 140).expect("valid fixed OPP");
        assert_eq!(req.min_perf, 140);
        assert_eq!(req.des_perf, 140);
        assert_eq!(req.max_perf, 140);
        assert_eq!(req.epp, 0);
        assert_eq!(
            rt_pinned_cppc_req(cap, 15),
            Err(AmdCppcError::InvalidRequestBounds)
        );
        assert_eq!(
            rt_pinned_cppc_req(cap, 197),
            Err(AmdCppcError::InvalidRequestBounds)
        );
    }

    #[test]
    fn x3d_ccd_selection_handles_9950x3d_asymmetry() {
        // 9950X3D layout: CCD0 has 3D V-Cache, CCD1 is high-frequency.
        assert_eq!(
            select_x3d_ccd(AmdX3dMode::Cache, true, false, false),
            X3D_CCD0
        );
        assert_eq!(
            select_x3d_ccd(AmdX3dMode::Frequency, true, false, false),
            X3D_CCD1
        );
        assert_eq!(
            select_x3d_ccd(AmdX3dMode::Frequency, true, false, true),
            X3D_CCD0
        );
        // Symmetric tie-break always picks CCD0.
        assert_eq!(
            select_x3d_ccd(AmdX3dMode::Frequency, false, false, false),
            X3D_CCD0
        );
        assert_eq!(
            select_x3d_ccd(AmdX3dMode::Cache, true, true, false),
            X3D_CCD0
        );
    }

    #[test]
    fn hfi_table_validation_rejects_truncated_and_bad_sig() {
        assert_eq!(
            parse_and_validate_hfi_table(&[0u8; 8], 0),
            Err(AmdHfiError::Truncated)
        );
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(&PCC_SIGNATURE.to_le_bytes());
        buf[16] = AMD_HETERO_RANKING_TABLE_MIN_VER;
        buf[17] = 2; // n_logical_processors
        buf[18] = 1; // n_capabilities
        buf[20] = 1; // n_bitmaps
        // Enable CPU 0 in bitmap 0 (offset 21..25)
        buf[21] = 1;
        let summary = parse_and_validate_hfi_table(&buf, 0).expect("valid HFI table");
        assert_eq!(summary.validated_classes, 1);
        assert!(summary.primary_class.is_some());
    }
}

#[cfg(kani)]
mod amd_fw_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_rt_pinned_cppc_req_is_fixed_and_in_range() {
        let cap = AmdCppcCap1 {
            lowest_perf: kani::any(),
            lowest_nonlinear_perf: kani::any(),
            nominal_perf: kani::any(),
            highest_perf: kani::any(),
            floor_perf_cnt: kani::any(),
        };
        let target: u8 = kani::any();
        if let Ok(req) = rt_pinned_cppc_req(cap, target) {
            assert!(req.min_perf == target && req.des_perf == target && req.max_perf == target);
            assert!(req.epp == 0);
            assert!(target >= cap.lowest_perf && target <= cap.highest_perf);
        }
    }

    #[kani::proof]
    fn kani_select_x3d_ccd_total_and_valid() {
        let mode = if kani::any::<bool>() {
            AmdX3dMode::Cache
        } else {
            AmdX3dMode::Frequency
        };
        let c0: bool = kani::any();
        let c1: bool = kani::any();
        let lat: bool = kani::any();
        let chosen = select_x3d_ccd(mode, c0, c1, lat);
        assert!(chosen == X3D_CCD0 || chosen == X3D_CCD1);
        if c0 == c1 {
            assert_eq!(chosen, X3D_CCD0);
        }
    }
}
