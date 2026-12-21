//! Kernel lockdown mode, baseline invariants, and strict command-line parser
//! for the `elysian-eac` profile.

use crate::{CmdlineError, EacError};

/// Monotonic kernel lockdown enforcement level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LockdownMode {
    /// Lockdown disabled (never accepted by `elysian-eac`).
    None = 0,
    /// Kernel integrity lockdown (`lockdown=integrity`).
    Integrity = 1,
    /// Kernel confidentiality lockdown (`lockdown=confidentiality`).
    Confidentiality = 2,
}

impl LockdownMode {
    /// Returns `true` when `self` enforces at least `required`.
    #[must_use]
    pub const fn is_at_least(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }

    /// Returns the stricter of `self` and `other`.
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        if (other as u8) > (self as u8) {
            other
        } else {
            self
        }
    }
}

/// Enforces one-way monotonic lockdown transitions.
///
/// Downgrading from a stricter mode (for example `Integrity -> None` or
/// `Confidentiality -> Integrity`) always fails with
/// [`EacError::LockdownDowngrade`].
pub const fn monotonic_lockdown_transition(
    current: LockdownMode,
    requested: LockdownMode,
) -> Result<LockdownMode, EacError> {
    if (requested as u8) < (current as u8) {
        Err(EacError::LockdownDowngrade)
    } else {
        Ok(requested)
    }
}

/// Observed or required security baseline for `elysian-eac`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EacKernelBaseline {
    /// Active kernel lockdown level.
    pub lockdown: LockdownMode,
    /// Whether signed kernel module enforcement (`module.sig_enforce=1`) is on.
    pub module_sig_enforce: bool,
    /// Whether `kexec` loading is permanently disabled (`kexec_load_disabled=1`).
    pub kexec_load_disabled: bool,
    /// Whether IOMMU passthrough is enabled (must be `false`).
    pub iommu_passthrough: bool,
    /// Whether UEFI Secure Boot verified the boot chain.
    pub secure_boot: bool,
    /// Whether a TPM 2.0 device is present and active.
    pub tpm_present: bool,
    /// Whether `debugfs` is restricted or disabled.
    pub debugfs_restricted: bool,
    /// Whether `/dev/mem` and `/dev/kmem` are strictly locked down.
    pub devmem_strict: bool,
    /// Whether unsigned eBPF programs are allowed (must be `false`).
    pub unsigned_bpf_allowed: bool,
}

impl EacKernelBaseline {
    /// Canonical strict baseline required by the `elysian-eac` profile.
    #[must_use]
    pub const fn elysian_eac() -> Self {
        Self {
            lockdown: LockdownMode::Integrity,
            module_sig_enforce: true,
            kexec_load_disabled: true,
            iommu_passthrough: false,
            secure_boot: true,
            tpm_present: true,
            debugfs_restricted: true,
            devmem_strict: true,
            unsigned_bpf_allowed: false,
        }
    }

    /// Returns `true` when every invariant in `required` is satisfied by `self`.
    #[must_use]
    pub const fn satisfies(&self, required: &Self) -> bool {
        evaluate_baseline(self, required).is_ok()
    }
}

/// Specific invariant failure returned by [`evaluate_baseline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyViolation {
    /// `lockdown` level is weaker than required.
    LockdownInsufficient,
    /// `module.sig_enforce=1` is not active.
    ModuleSigNotEnforced,
    /// `kexec_load_disabled=1` is not active.
    KexecEnabled,
    /// IOMMU passthrough is enabled.
    IommuPassthroughEnabled,
    /// UEFI Secure Boot is disabled.
    SecureBootDisabled,
    /// TPM 2.0 is absent.
    TpmAbsent,
    /// `debugfs` is exposed without lockdown restriction.
    DebugfsExposed,
    /// `/dev/mem` or `/dev/kmem` is exposed.
    DevmemExposed,
    /// Unsigned eBPF bytecode loading is allowed.
    UnsignedBpfAllowed,
}

/// Fail-closed comparison of an observed baseline against a required baseline.
pub const fn evaluate_baseline(
    observed: &EacKernelBaseline,
    required: &EacKernelBaseline,
) -> Result<(), PolicyViolation> {
    if !observed.lockdown.is_at_least(required.lockdown) {
        return Err(PolicyViolation::LockdownInsufficient);
    }
    if required.module_sig_enforce && !observed.module_sig_enforce {
        return Err(PolicyViolation::ModuleSigNotEnforced);
    }
    if required.kexec_load_disabled && !observed.kexec_load_disabled {
        return Err(PolicyViolation::KexecEnabled);
    }
    if !required.iommu_passthrough && observed.iommu_passthrough {
        return Err(PolicyViolation::IommuPassthroughEnabled);
    }
    if required.secure_boot && !observed.secure_boot {
        return Err(PolicyViolation::SecureBootDisabled);
    }
    if required.tpm_present && !observed.tpm_present {
        return Err(PolicyViolation::TpmAbsent);
    }
    if required.debugfs_restricted && !observed.debugfs_restricted {
        return Err(PolicyViolation::DebugfsExposed);
    }
    if required.devmem_strict && !observed.devmem_strict {
        return Err(PolicyViolation::DevmemExposed);
    }
    if !required.unsigned_bpf_allowed && observed.unsigned_bpf_allowed {
        return Err(PolicyViolation::UnsignedBpfAllowed);
    }
    Ok(())
}

/// Validated `elysian-eac` parameters extracted from a kernel command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EacCmdlineReport {
    /// Parsed `lockdown=` mode (`Integrity` or `Confidentiality`).
    pub lockdown: LockdownMode,
    /// Confirmed `module.sig_enforce=1`.
    pub module_sig_enforce: bool,
    /// Confirmed `kexec_load_disabled=1`.
    pub kexec_load_disabled: bool,
    /// Confirmed `iommu.passthrough=0` (and absence of `iommu=pt`).
    pub iommu_no_passthrough: bool,
}

/// Strictly parses and validates a whitespace-delimited kernel command line
/// against the mandatory `elysian-eac` boot parameters.
///
/// Enforces:
/// - `lockdown=integrity` or `lockdown=confidentiality` (rejects `none`/other)
/// - `module.sig_enforce=1` (rejects `0`/other)
/// - `kexec_load_disabled=1` (rejects `0`/other)
/// - `iommu.passthrough=0` (rejects `1`/`iommu=pt`)
/// - Rejects `debugfs=on`, `efi=novars`, and conflicting duplicate keys.
pub fn parse_and_validate_cmdline(cmdline: &str) -> Result<EacCmdlineReport, EacError> {
    let mut lockdown: Option<LockdownMode> = None;
    let mut module_sig: Option<bool> = None;
    let mut kexec_disabled: Option<bool> = None;
    let mut iommu_pt: Option<bool> = None;

    for raw in cmdline.split_ascii_whitespace() {
        if let Some(val) = raw.strip_prefix("lockdown=") {
            let parsed = match val {
                "integrity" => LockdownMode::Integrity,
                "confidentiality" => LockdownMode::Confidentiality,
                _ => return Err(EacError::CmdlineRejected(CmdlineError::InvalidLockdown)),
            };
            if let Some(prev) = lockdown
                && prev != parsed
            {
                return Err(EacError::CmdlineRejected(
                    CmdlineError::ConflictingDuplicate,
                ));
            }
            lockdown = Some(parsed);
        } else if let Some(val) = raw.strip_prefix("module.sig_enforce=") {
            let parsed = match val {
                "1" => true,
                _ => {
                    return Err(EacError::CmdlineRejected(
                        CmdlineError::InvalidModuleSigEnforce,
                    ));
                }
            };
            if let Some(prev) = module_sig
                && prev != parsed
            {
                return Err(EacError::CmdlineRejected(
                    CmdlineError::ConflictingDuplicate,
                ));
            }
            module_sig = Some(parsed);
        } else if let Some(val) = raw.strip_prefix("kexec_load_disabled=") {
            let parsed = match val {
                "1" => true,
                _ => {
                    return Err(EacError::CmdlineRejected(
                        CmdlineError::InvalidKexecDisabled,
                    ));
                }
            };
            if let Some(prev) = kexec_disabled
                && prev != parsed
            {
                return Err(EacError::CmdlineRejected(
                    CmdlineError::ConflictingDuplicate,
                ));
            }
            kexec_disabled = Some(parsed);
        } else if let Some(val) = raw.strip_prefix("iommu.passthrough=") {
            let parsed = match val {
                "0" => false,
                _ => {
                    return Err(EacError::CmdlineRejected(
                        CmdlineError::IommuPassthroughForbidden,
                    ));
                }
            };
            if let Some(prev) = iommu_pt
                && prev != parsed
            {
                return Err(EacError::CmdlineRejected(
                    CmdlineError::ConflictingDuplicate,
                ));
            }
            iommu_pt = Some(parsed);
        } else if raw == "iommu=pt" {
            return Err(EacError::CmdlineRejected(
                CmdlineError::IommuPassthroughForbidden,
            ));
        } else if raw == "debugfs=on" || raw == "efi=novars" || raw == "module.sig_enforce" {
            return Err(EacError::CmdlineRejected(CmdlineError::ForbiddenOverride));
        }
    }

    let lockdown = lockdown.ok_or(EacError::CmdlineRejected(CmdlineError::MissingLockdown))?;
    if !lockdown.is_at_least(LockdownMode::Integrity) {
        return Err(EacError::CmdlineRejected(CmdlineError::InvalidLockdown));
    }
    let module_sig_enforce = module_sig.ok_or(EacError::CmdlineRejected(
        CmdlineError::MissingModuleSigEnforce,
    ))?;
    let kexec_load_disabled = kexec_disabled.ok_or(EacError::CmdlineRejected(
        CmdlineError::MissingKexecDisabled,
    ))?;
    let iommu_pt = iommu_pt.ok_or(EacError::CmdlineRejected(
        CmdlineError::MissingIommuNoPassthrough,
    ))?;

    Ok(EacCmdlineReport {
        lockdown,
        module_sig_enforce,
        kexec_load_disabled,
        iommu_no_passthrough: !iommu_pt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_integrity_and_confidentiality_cmdlines_pass() {
        let rep = parse_and_validate_cmdline(
            "root=zfs:rpool/ROOT lockdown=integrity module.sig_enforce=1 \
             kexec_load_disabled=1 iommu.passthrough=0 quiet",
        )
        .unwrap();
        assert_eq!(rep.lockdown, LockdownMode::Integrity);
        assert!(rep.module_sig_enforce);
        assert!(rep.kexec_load_disabled);
        assert!(rep.iommu_no_passthrough);

        let conf = parse_and_validate_cmdline(
            "lockdown=confidentiality module.sig_enforce=1 kexec_load_disabled=1 iommu.passthrough=0",
        )
        .unwrap();
        assert_eq!(conf.lockdown, LockdownMode::Confidentiality);
    }

    #[test]
    fn cmdline_rejects_downgrades_conflicts_and_overrides() {
        let base =
            "lockdown=integrity module.sig_enforce=1 kexec_load_disabled=1 iommu.passthrough=0";
        assert_eq!(
            parse_and_validate_cmdline(
                "module.sig_enforce=1 kexec_load_disabled=1 iommu.passthrough=0"
            ),
            Err(EacError::CmdlineRejected(CmdlineError::MissingLockdown))
        );
        assert_eq!(
            parse_and_validate_cmdline(
                "lockdown=none module.sig_enforce=1 kexec_load_disabled=1 iommu.passthrough=0"
            ),
            Err(EacError::CmdlineRejected(CmdlineError::InvalidLockdown))
        );
        assert_eq!(
            parse_and_validate_cmdline(&format!("{base} lockdown=confidentiality")),
            Err(EacError::CmdlineRejected(
                CmdlineError::ConflictingDuplicate
            ))
        );
        assert_eq!(
            parse_and_validate_cmdline(
                "lockdown=integrity module.sig_enforce=0 kexec_load_disabled=1 iommu.passthrough=0"
            ),
            Err(EacError::CmdlineRejected(
                CmdlineError::InvalidModuleSigEnforce
            ))
        );
        assert_eq!(
            parse_and_validate_cmdline(
                "lockdown=integrity module.sig_enforce=1 kexec_load_disabled=0 iommu.passthrough=0"
            ),
            Err(EacError::CmdlineRejected(
                CmdlineError::InvalidKexecDisabled
            ))
        );
        assert_eq!(
            parse_and_validate_cmdline(&format!("{base} iommu=pt")),
            Err(EacError::CmdlineRejected(
                CmdlineError::IommuPassthroughForbidden
            ))
        );
        assert_eq!(
            parse_and_validate_cmdline(
                "lockdown=integrity module.sig_enforce=1 kexec_load_disabled=1 iommu.passthrough=1"
            ),
            Err(EacError::CmdlineRejected(
                CmdlineError::IommuPassthroughForbidden
            ))
        );
        assert_eq!(
            parse_and_validate_cmdline(&format!("{base} debugfs=on")),
            Err(EacError::CmdlineRejected(CmdlineError::ForbiddenOverride))
        );
        assert_eq!(
            parse_and_validate_cmdline(&format!("{base} efi=novars")),
            Err(EacError::CmdlineRejected(CmdlineError::ForbiddenOverride))
        );
    }

    #[test]
    fn baseline_and_monotonic_transitions_fail_closed() {
        let req = EacKernelBaseline::elysian_eac();
        assert_eq!(evaluate_baseline(&req, &req), Ok(()));

        let mut weak = req;
        weak.iommu_passthrough = true;
        assert_eq!(
            evaluate_baseline(&weak, &req),
            Err(PolicyViolation::IommuPassthroughEnabled)
        );
        weak.iommu_passthrough = false;
        weak.unsigned_bpf_allowed = true;
        assert_eq!(
            evaluate_baseline(&weak, &req),
            Err(PolicyViolation::UnsignedBpfAllowed)
        );

        assert_eq!(
            monotonic_lockdown_transition(LockdownMode::Integrity, LockdownMode::Confidentiality),
            Ok(LockdownMode::Confidentiality)
        );
        assert_eq!(
            monotonic_lockdown_transition(LockdownMode::Confidentiality, LockdownMode::Integrity),
            Err(EacError::LockdownDowngrade)
        );
        assert_eq!(
            monotonic_lockdown_transition(LockdownMode::Integrity, LockdownMode::None),
            Err(EacError::LockdownDowngrade)
        );
    }
}
