//! Configurable VBS/HVCI security-vs-performance profile matrix and VTL0/VTL1
//! NPT `W^X` red-team policy validator.

/// Virtual Trust Level (VTL) partitioning domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtlLevel {
    /// Normal world guest OS domain.
    Vtl0,
    /// Secure kernel / isolated enclave domain.
    Vtl1,
}

/// Configurable VBS/HVCI operational profile balancing hardening and latency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VbsProfile {
    /// Maximum isolation: strict HVCI, mandatory signing, no user JIT exceptions, strict IOMMU.
    Strict,
    /// Default desktop/workstation profile: HVCI + VTL1 + signed kernel, bounded user JIT.
    Balanced,
    /// Gaming profile: retains VTL1 + strict kernel `W^X` + IOMMU while relaxing user JIT heuristics.
    Gaming,
    /// Hard-RT deterministic profile: strict VTL1/HVCI with pinned pages and zero dynamic relocations.
    RtDeterministic,
}

/// Concrete security policy derived from a [`VbsProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VbsPolicyConfig {
    /// Selected profile.
    pub profile: VbsProfile,
    /// Hypervisor-enforced Code Integrity active (kernel `W^X` locked by VTL1).
    pub hvci_enabled: bool,
    /// VTL1 secure kernel isolation active.
    pub vtl1_isolated: bool,
    /// Kernel modules must carry a valid cryptographic signature.
    pub require_signed_kernel_modules: bool,
    /// Dynamic writable-then-executable user-mode JIT transitions permitted.
    pub allow_user_jit_transitions: bool,
    /// DMA buffers must lie inside an IOMMU-isolated GPA window.
    pub require_iommu_dma: bool,
    /// Whether runtime downgrade away from this profile is forbidden.
    pub lock_no_downgrade: bool,
}

impl VbsProfile {
    /// Returns the canonical policy configuration for this profile.
    #[must_use]
    pub const fn config(self) -> VbsPolicyConfig {
        match self {
            Self::Strict => VbsPolicyConfig {
                profile: self,
                hvci_enabled: true,
                vtl1_isolated: true,
                require_signed_kernel_modules: true,
                allow_user_jit_transitions: false,
                require_iommu_dma: true,
                lock_no_downgrade: true,
            },
            Self::Balanced => VbsPolicyConfig {
                profile: self,
                hvci_enabled: true,
                vtl1_isolated: true,
                require_signed_kernel_modules: true,
                allow_user_jit_transitions: true,
                require_iommu_dma: true,
                lock_no_downgrade: false,
            },
            Self::Gaming => VbsPolicyConfig {
                profile: self,
                hvci_enabled: true,
                vtl1_isolated: true,
                require_signed_kernel_modules: true,
                allow_user_jit_transitions: true,
                require_iommu_dma: true,
                lock_no_downgrade: false,
            },
            Self::RtDeterministic => VbsPolicyConfig {
                profile: self,
                hvci_enabled: true,
                vtl1_isolated: true,
                require_signed_kernel_modules: true,
                allow_user_jit_transitions: false,
                require_iommu_dma: true,
                lock_no_downgrade: true,
            },
        }
    }

    /// Relative security rank (`RtDeterministic` and `Strict` are highest).
    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Gaming => 1,
            Self::Balanced => 2,
            Self::Strict | Self::RtDeterministic => 3,
        }
    }
}

/// Nested Page Table (NPT) mapping descriptor checked by the red-team validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptMapping {
    /// Domain owning this mapping.
    pub vtl: VtlLevel,
    /// Guest physical start address (4 KiB page-aligned).
    pub gpa_start: u64,
    /// Byte length (non-zero, 4 KiB page-aligned).
    pub len: u64,
    /// Read permission.
    pub read: bool,
    /// Write permission.
    pub write: bool,
    /// Execute permission.
    pub execute: bool,
    /// Whether this mapping belongs to VTL1-protected memory.
    pub vtl1_protected: bool,
}

/// Policy violation returned by the VBS/HVCI red-team validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyViolation {
    /// Mapping had both `write` and `execute` permissions (`W^X` violation).
    WxViolation,
    /// VTL0 attempted to map or write VTL1-protected physical memory.
    VtlBoundaryBreach,
    /// Address or length was zero, misaligned, or overflowed `u64`.
    InvalidRange,
    /// Profile transition attempted to downgrade a locked high-assurance profile.
    DowngradeForbidden,
    /// Unsigned kernel module rejected under active HVCI.
    UnsignedKernelModule,
    /// DMA window exceeded or fell outside the IOMMU-isolated GPA aperture.
    DmaOutOfIommuWindow,
}

/// Page size required for NPT mappings and DMA isolation checks.
pub const NPT_PAGE_SIZE: u64 = 4096;

/// Validates an NPT mapping against VTL0/VTL1 isolation and strict `W^X` rules.
pub const fn validate_npt_mapping(
    cfg: &VbsPolicyConfig,
    mapping: &NptMapping,
) -> Result<u64, PolicyViolation> {
    if mapping.len == 0
        || (mapping.gpa_start & (NPT_PAGE_SIZE - 1)) != 0
        || (mapping.len & (NPT_PAGE_SIZE - 1)) != 0
    {
        return Err(PolicyViolation::InvalidRange);
    }
    let Some(end) = mapping.gpa_start.checked_add(mapping.len) else {
        return Err(PolicyViolation::InvalidRange);
    };
    if cfg.hvci_enabled && mapping.write && mapping.execute {
        return Err(PolicyViolation::WxViolation);
    }
    if cfg.vtl1_isolated
        && matches!(mapping.vtl, VtlLevel::Vtl0)
        && mapping.vtl1_protected
        && (mapping.write || mapping.execute)
    {
        return Err(PolicyViolation::VtlBoundaryBreach);
    }
    Ok(end)
}

/// Rejects runtime downgrades away from locked high-assurance profiles.
pub const fn validate_profile_transition(
    current: VbsProfile,
    next: VbsProfile,
) -> Result<(), PolicyViolation> {
    let cur_cfg = current.config();
    if cur_cfg.lock_no_downgrade && next.security_rank() < current.security_rank() {
        return Err(PolicyViolation::DowngradeForbidden);
    }
    Ok(())
}

/// Rejects unsigned kernel modules whenever HVCI or module signing is active.
pub const fn validate_module_load(
    cfg: &VbsPolicyConfig,
    signature_valid: bool,
) -> Result<(), PolicyViolation> {
    if (cfg.hvci_enabled || cfg.require_signed_kernel_modules) && !signature_valid {
        return Err(PolicyViolation::UnsignedKernelModule);
    }
    Ok(())
}

/// Validates that a DMA range `[dma_start, dma_start + dma_len)` lies strictly
/// inside the IOMMU-isolated GPA window `[win_start, win_start + win_len)`.
pub const fn validate_dma_window(
    cfg: &VbsPolicyConfig,
    dma_start: u64,
    dma_len: u64,
    win_start: u64,
    win_len: u64,
) -> Result<(), PolicyViolation> {
    if dma_len == 0 || win_len == 0 {
        return Err(PolicyViolation::InvalidRange);
    }
    let Some(dma_end) = dma_start.checked_add(dma_len) else {
        return Err(PolicyViolation::InvalidRange);
    };
    let Some(win_end) = win_start.checked_add(win_len) else {
        return Err(PolicyViolation::InvalidRange);
    };
    if cfg.require_iommu_dma && (dma_start < win_start || dma_end > win_end) {
        return Err(PolicyViolation::DmaOutOfIommuWindow);
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn vbs_profiles_enforce_wx_vtl1_signing_and_dma() {
        let strict = VbsProfile::Strict.config();
        let rx_ok = NptMapping {
            vtl: VtlLevel::Vtl1,
            gpa_start: 0x1000_0000,
            len: 0x2000,
            read: true,
            write: false,
            execute: true,
            vtl1_protected: true,
        };
        assert_eq!(validate_npt_mapping(&strict, &rx_ok), Ok(0x1000_2000));

        let wx_bad = NptMapping {
            write: true,
            ..rx_ok
        };
        assert_eq!(
            validate_npt_mapping(&strict, &wx_bad),
            Err(PolicyViolation::WxViolation)
        );

        let vtl_breach = NptMapping {
            vtl: VtlLevel::Vtl0,
            write: true,
            execute: false,
            ..rx_ok
        };
        assert_eq!(
            validate_npt_mapping(&strict, &vtl_breach),
            Err(PolicyViolation::VtlBoundaryBreach)
        );

        assert_eq!(
            validate_profile_transition(VbsProfile::Strict, VbsProfile::Gaming),
            Err(PolicyViolation::DowngradeForbidden)
        );
        assert_eq!(
            validate_profile_transition(VbsProfile::Strict, VbsProfile::RtDeterministic),
            Ok(())
        );
        assert_eq!(
            validate_module_load(&strict, false),
            Err(PolicyViolation::UnsignedKernelModule)
        );
        assert_eq!(
            validate_dma_window(&strict, 0x2000, 0x1000, 0x1000, 0x4000),
            Ok(())
        );
        assert_eq!(
            validate_dma_window(&strict, 0x4000, 0x2000, 0x1000, 0x4000),
            Err(PolicyViolation::DmaOutOfIommuWindow)
        );
    }
}
