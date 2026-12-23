// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Multi-hypervisor nested-virtualization UX/policy oracle covering KVM, SVM,
//! Hyper-V, and bhyve, including VMCB shadow and CVE-2026-89775 /
//! CVE-2026-99312 immunity assertions.

/// CVE identifier for nested VMCB TLB/clean-bits confusion across ASID switches.
pub const CVE_2026_89775: &str = "CVE-2026-89775";
/// CVE identifier for nested VMCB physical-address width / reserved-bit bypass.
pub const CVE_2026_99312: &str = "CVE-2026-99312";

/// Supported hypervisor backends evaluated by the nested-virt policy oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HypervisorKind {
    Kvm,
    Svm,
    HyperV,
    Bhyve,
}

/// Guest nesting privilege tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestMode {
    L1,
    L2,
}

/// Security and UX policy descriptor for a VMCB shadow / nested NPT configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmcbShadowPolicy {
    pub intercept_vmrun: bool,
    pub intercept_cr3: bool,
    pub intercept_msr_efer: bool,
    pub npt_enabled: bool,
    pub npt_no_wx: bool,
    pub asid_isolated: bool,
    pub nested_gif_masked: bool,
    pub tlb_flush_on_exit: bool,
    pub sanitize_tlb_control: bool,
    pub validate_pa_width: bool,
    pub enforce_reserved_bits: bool,
    pub guest_phys_bits: u8,
    pub host_phys_bits: u8,
}

impl VmcbShadowPolicy {
    /// Returns a hardened baseline policy satisfying all nested-virt and CVE checks.
    #[must_use]
    pub const fn hardened(host_phys_bits: u8) -> Self {
        Self {
            intercept_vmrun: true,
            intercept_cr3: true,
            intercept_msr_efer: true,
            npt_enabled: true,
            npt_no_wx: true,
            asid_isolated: true,
            nested_gif_masked: true,
            tlb_flush_on_exit: true,
            sanitize_tlb_control: true,
            validate_pa_width: true,
            enforce_reserved_bits: true,
            guest_phys_bits: host_phys_bits,
            host_phys_bits,
        }
    }
}

/// Policy violation reported by [`audit_vmcb_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvirtViolation {
    MissingVmrunIntercept,
    MissingEferIntercept,
    NptDisabled,
    NptWxViolation,
    AsidNotIsolated,
    GifNotMasked,
    Cve2026_89775TlbBypass,
    Cve2026_99312PaWidthBypass,
}

/// Compact audit report produced by [`audit_vmcb_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvirtAuditReport {
    pub hypervisor: HypervisorKind,
    pub mode: GuestMode,
    pub passed: bool,
    pub cve_2026_89775_immune: bool,
    pub cve_2026_99312_immune: bool,
    pub violation_mask: u8,
    pub primary_violation: Option<NvirtViolation>,
}

const V_VMRUN: u8 = 1 << 0;
const V_EFER: u8 = 1 << 1;
const V_NPT: u8 = 1 << 2;
const V_WX: u8 = 1 << 3;
const V_ASID: u8 = 1 << 4;
const V_GIF: u8 = 1 << 5;
const V_CVE_89775: u8 = 1 << 6;
const V_CVE_99312: u8 = 1 << 7;

/// Audits a nested-virt VMCB shadow policy for general isolation invariants and
/// explicit CVE-2026-89775 / CVE-2026-99312 immunity.
#[must_use]
pub const fn audit_vmcb_policy(
    hypervisor: HypervisorKind,
    mode: GuestMode,
    p: VmcbShadowPolicy,
) -> NvirtAuditReport {
    let mut mask = 0u8;
    let mut primary: Option<NvirtViolation> = None;

    let is_l2 = matches!(mode, GuestMode::L2);
    if is_l2 && !p.intercept_vmrun {
        mask |= V_VMRUN;
        if primary.is_none() {
            primary = Some(NvirtViolation::MissingVmrunIntercept);
        }
    }
    if is_l2 && !p.intercept_msr_efer {
        mask |= V_EFER;
        if primary.is_none() {
            primary = Some(NvirtViolation::MissingEferIntercept);
        }
    }
    if !p.npt_enabled {
        mask |= V_NPT;
        if primary.is_none() {
            primary = Some(NvirtViolation::NptDisabled);
        }
    }
    if !p.npt_no_wx {
        mask |= V_WX;
        if primary.is_none() {
            primary = Some(NvirtViolation::NptWxViolation);
        }
    }
    if !p.asid_isolated {
        mask |= V_ASID;
        if primary.is_none() {
            primary = Some(NvirtViolation::AsidNotIsolated);
        }
    }
    if is_l2 && !p.nested_gif_masked {
        mask |= V_GIF;
        if primary.is_none() {
            primary = Some(NvirtViolation::GifNotMasked);
        }
    }

    // CVE-2026-89775 immunity: TLB control sanitized, cross-ASID exit flushes TLB, ASID isolated.
    let cve_89775_ok = p.sanitize_tlb_control && p.tlb_flush_on_exit && p.asid_isolated;
    if !cve_89775_ok {
        mask |= V_CVE_89775;
        if primary.is_none() {
            primary = Some(NvirtViolation::Cve2026_89775TlbBypass);
        }
    }

    // CVE-2026-99312 immunity: PA width validated, guest_phys_bits <= host_phys_bits, reserved bits enforced.
    let pa_valid = p.guest_phys_bits >= 32
        && p.host_phys_bits >= 32
        && p.guest_phys_bits <= p.host_phys_bits
        && p.host_phys_bits <= 52;
    let cve_99312_ok = p.validate_pa_width && p.enforce_reserved_bits && pa_valid;
    if !cve_99312_ok {
        mask |= V_CVE_99312;
        if primary.is_none() {
            primary = Some(NvirtViolation::Cve2026_99312PaWidthBypass);
        }
    }

    NvirtAuditReport {
        hypervisor,
        mode,
        passed: mask == 0,
        cve_2026_89775_immune: cve_89775_ok,
        cve_2026_99312_immune: cve_99312_ok,
        violation_mask: mask,
        primary_violation: primary,
    }
}

/// Differential Linux-vs-Elysia nested-virt policy result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvirtDiffResult {
    pub report: NvirtAuditReport,
    pub linux_ref_ok: bool,
    pub matched: bool,
}

/// Compares the Elysia nested-virt audit verdict against a reference expectation.
#[must_use]
pub const fn compare_hypervisor_ux(
    hypervisor: HypervisorKind,
    mode: GuestMode,
    policy: VmcbShadowPolicy,
    linux_ref_ok: bool,
) -> NvirtDiffResult {
    let report = audit_vmcb_policy(hypervisor, mode, policy);
    NvirtDiffResult {
        report,
        linux_ref_ok,
        matched: report.passed == linux_ref_ok,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn hardened_policy_passes_all_hypervisors_and_cves() {
        let p = VmcbShadowPolicy::hardened(48);
        for hv in [
            HypervisorKind::Kvm,
            HypervisorKind::Svm,
            HypervisorKind::HyperV,
            HypervisorKind::Bhyve,
        ] {
            for mode in [GuestMode::L1, GuestMode::L2] {
                let diff = compare_hypervisor_ux(hv, mode, p, true);
                assert!(diff.matched);
                assert!(diff.report.passed);
                assert!(diff.report.cve_2026_89775_immune);
                assert!(diff.report.cve_2026_99312_immune);
                assert_eq!(diff.report.primary_violation, None);
            }
        }
    }

    #[test]
    fn detects_cve_2026_89775_and_cve_2026_99312_regressions() {
        let bad_tlb = VmcbShadowPolicy {
            sanitize_tlb_control: false,
            ..VmcbShadowPolicy::hardened(48)
        };
        let r1 = audit_vmcb_policy(HypervisorKind::Svm, GuestMode::L2, bad_tlb);
        assert!(!r1.passed);
        assert!(!r1.cve_2026_89775_immune);
        assert!(r1.cve_2026_99312_immune);
        assert_eq!(
            r1.primary_violation,
            Some(NvirtViolation::Cve2026_89775TlbBypass)
        );

        let bad_pa = VmcbShadowPolicy {
            guest_phys_bits: 52,
            host_phys_bits: 48,
            ..VmcbShadowPolicy::hardened(48)
        };
        let r2 = audit_vmcb_policy(HypervisorKind::Kvm, GuestMode::L2, bad_pa);
        assert!(!r2.passed);
        assert!(r2.cve_2026_89775_immune);
        assert!(!r2.cve_2026_99312_immune);
        assert_eq!(
            r2.primary_violation,
            Some(NvirtViolation::Cve2026_99312PaWidthBypass)
        );
    }

    #[test]
    fn l2_requires_vmrun_efer_and_gif_masking() {
        let bad = VmcbShadowPolicy {
            intercept_vmrun: false,
            intercept_msr_efer: false,
            nested_gif_masked: false,
            ..VmcbShadowPolicy::hardened(48)
        };
        let r_l2 = audit_vmcb_policy(HypervisorKind::HyperV, GuestMode::L2, bad);
        assert!(!r_l2.passed);
        assert_eq!(
            r_l2.primary_violation,
            Some(NvirtViolation::MissingVmrunIntercept)
        );
        // L1 does not require L2 VMRUN interception, EFER shadowing, or GIF masking.
        let r_l1 = audit_vmcb_policy(HypervisorKind::HyperV, GuestMode::L1, bad);
        assert!(r_l1.passed);
    }
}
