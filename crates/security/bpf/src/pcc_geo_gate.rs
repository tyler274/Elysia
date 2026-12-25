//! Unified Cut-Rank Static Complexity Pre-Check & PCC Geometric Certificate Gate (`DAB-584`).
//!
//! Combines:
//! - [`crate::complexity::verify_geo_cost_certificate`] (recomputed cut-rank,
//!   live-register masks, SHA-256 digest, and `ComplexityConfig` ceilings), and
//! - [`crate::pcc::check_pcc_certificate_with_config`] (single-pass O(N) PCC
//!   register/stack/call/termination checker),
//!
//! enforcing strict cross-certificate digest/length binding so a valid
//! `GeoCostCertificate` from program A can never be spliced with a valid
//! `PccCertificate` from program B.

#![forbid(unsafe_code)]

use crate::complexity::{
    ComplexityConfig, ComplexityError, ComplexityReport, GeoCostCertificate, precheck_complexity,
    verify_geo_cost_certificate,
};
use crate::isa::BpfInsn;
use crate::pcc::{
    PccCertificate, PccConfig, PccError, PccSummary, check_pcc_certificate_with_config,
};
use crate::token_cap::ct_eq_32;
use crate::verifier::{VerifiedProgram, VerifierConfig, VerifyError, verify};

/// Result of passing both geometric complexity verification and O(N) PCC checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccGeoVerification {
    /// Verified single-pass PCC summary.
    pub pcc: PccSummary,
    /// Verified static cut-rank complexity report.
    pub complexity: ComplexityReport,
    /// Common SHA-256 digest binding bytecode and both certificates.
    pub program_sha256: [u8; 32],
}

/// Errors returned by [`verify_pcc_with_geo_cost`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PccGeoError {
    /// Static cut-rank complexity check or geometric certificate failed.
    Complexity(ComplexityError),
    /// Single-pass PCC certificate check failed.
    Pcc(PccError),
    /// `GeoCostCertificate` and `PccCertificate` bind different bytecode digests.
    CrossCertDigestMismatch,
    /// `GeoCostCertificate` and `PccCertificate` bind different program lengths.
    CrossCertLengthMismatch,
    /// PCC instruction count exceeds the geometric certificate's `certified_insns`.
    PccInsnsExceedGeoBound {
        /// Instruction count reported by the PCC checker.
        actual: usize,
        /// Upper bound attested in the geometric cost certificate.
        certified: u64,
    },
}

/// Errors returned by [`precheck_and_verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrecheckVerifyError {
    /// Static cut-rank complexity pre-check rejected the program before fixpoint verification.
    Complexity(ComplexityError),
    /// Abstract-interpretation verifier rejected the program.
    Verifier(VerifyError),
}

/// Check that a geometric certificate and a PCC certificate bind the same
/// program digest and instruction count.
#[must_use]
pub const fn cross_cert_binding_ok(
    geo_sha256: &[u8; 32],
    geo_len: u32,
    pcc_sha256: &[u8; 32],
    pcc_len: u32,
) -> bool {
    geo_len == pcc_len && ct_eq_32(geo_sha256, pcc_sha256)
}

/// Independently verify both a [`GeoCostCertificate`] and a [`PccCertificate`]
/// against `insns`, enforcing cross-certificate digest/length binding and
/// `pcc.insn_count <= geo_cert.certified_insns`.
pub fn verify_pcc_with_geo_cost(
    insns: &[BpfInsn],
    geo_cert: &GeoCostCertificate,
    pcc_cert: &PccCertificate,
    geo_cfg: &ComplexityConfig,
    pcc_cfg: &PccConfig,
) -> Result<PccGeoVerification, PccGeoError> {
    let complexity =
        verify_geo_cost_certificate(insns, geo_cert, geo_cfg).map_err(PccGeoError::Complexity)?;

    if geo_cert.program_len != pcc_cert.prog_len {
        return Err(PccGeoError::CrossCertLengthMismatch);
    }
    if !ct_eq_32(&geo_cert.program_sha256, &pcc_cert.prog_digest) {
        return Err(PccGeoError::CrossCertDigestMismatch);
    }

    let pcc =
        check_pcc_certificate_with_config(insns, pcc_cert, pcc_cfg).map_err(PccGeoError::Pcc)?;

    if (pcc.insn_count as u64) > geo_cert.certified_insns {
        return Err(PccGeoError::PccInsnsExceedGeoBound {
            actual: pcc.insn_count,
            certified: geo_cert.certified_insns,
        });
    }

    Ok(PccGeoVerification {
        pcc,
        complexity,
        program_sha256: geo_cert.program_sha256,
    })
}

/// Run the static cut-rank complexity pre-check strictly before the
/// abstract-interpretation fixpoint verifier (`sys_bpf` `BPF_PROG_LOAD` order).
pub fn precheck_and_verify(
    insns: &[BpfInsn],
    geo_cfg: &ComplexityConfig,
    verif_cfg: &VerifierConfig,
) -> Result<(ComplexityReport, VerifiedProgram), PrecheckVerifyError> {
    let report = precheck_complexity(insns, geo_cfg).map_err(PrecheckVerifyError::Complexity)?;
    let verified = verify(insns, verif_cfg).map_err(PrecheckVerifyError::Verifier)?;
    Ok((report, verified))
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::complexity::emit_geo_cost_certificate;
    use crate::isa::{BPF_ALU64, BPF_K, BPF_MOV, BPF_REG_0};
    use crate::pcc::emit_pcc_certificate_for_linear_prog;

    fn linear_ret(val: i32) -> [BpfInsn; 2] {
        [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, val),
            BpfInsn::exit(),
        ]
    }

    #[test]
    fn unified_pcc_and_geo_cert_roundtrip_and_splice_rejection() {
        let prog_a = linear_ret(42);
        let prog_b = linear_ret(99);
        let geo_cfg = ComplexityConfig::default();
        let pcc_cfg = PccConfig::default();

        let geo_a = emit_geo_cost_certificate(&prog_a, &geo_cfg).unwrap();
        let pcc_a = emit_pcc_certificate_for_linear_prog(&prog_a, &pcc_cfg).unwrap();
        let pcc_b = emit_pcc_certificate_for_linear_prog(&prog_b, &pcc_cfg).unwrap();

        let ok = verify_pcc_with_geo_cost(&prog_a, &geo_a, &pcc_a, &geo_cfg, &pcc_cfg).unwrap();
        assert_eq!(ok.pcc.insn_count, 2);
        assert_eq!(ok.program_sha256, geo_a.program_sha256);

        // Splicing valid GeoCost(A) with valid PCC(B) must fail closed.
        assert_eq!(
            verify_pcc_with_geo_cost(&prog_a, &geo_a, &pcc_b, &geo_cfg, &pcc_cfg),
            Err(PccGeoError::CrossCertDigestMismatch)
        );

        // Cross-cert length mismatch fails closed.
        let mut pcc_short = pcc_a.clone();
        pcc_short.prog_len = 1;
        assert_eq!(
            verify_pcc_with_geo_cost(&prog_a, &geo_a, &pcc_short, &geo_cfg, &pcc_cfg),
            Err(PccGeoError::CrossCertLengthMismatch)
        );
    }

    #[test]
    fn precheck_and_verify_gates_before_verifier() {
        let prog = linear_ret(7);
        let (report, _verified) = precheck_and_verify(
            &prog,
            &ComplexityConfig::default(),
            &VerifierConfig::default(),
        )
        .unwrap();
        assert_eq!(report.block_count, 1);

        let tight = ComplexityConfig {
            max_cut_rank: 0,
            max_mean_width_q16: 0,
            max_estimated_states: 0,
            ..ComplexityConfig::default()
        };
        assert!(matches!(
            precheck_and_verify(&prog, &tight, &VerifierConfig::default()),
            Err(PrecheckVerifyError::Complexity(_))
        ));
    }
}

#[cfg(kani)]
mod pcc_geo_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_cross_cert_binding_rejects_mismatch() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let idx: usize = kani::any::<usize>() % 32;
        let va: u8 = kani::any();
        let vb: u8 = kani::any();
        a[idx] = va;
        b[idx] = vb;
        let len_a: u32 = kani::any();
        let len_b: u32 = kani::any();
        let ok = cross_cert_binding_ok(&a, len_a, &b, len_b);
        assert_eq!(ok, len_a == len_b && va == vb);
    }
}
