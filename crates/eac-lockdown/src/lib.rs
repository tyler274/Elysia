//! Pure-safe `#![no_std]` kernel lockdown, command-line baseline, BPF LSM
//! hook policy, and pre-enrollment attestation checks for Elysia's `elysian-eac`
//! profile (`DAB-625`–`627`).
//!
//! Zero dependencies, zero `unsafe`, zero heap allocation, and zero embedded
//! cryptographic secrets.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod attestation;
pub mod bpf_lsm;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

pub use attestation::{
    AttestationQuoteCheck, PCR_BITMAP_REQUIRED, PCR_BOOT_LOADER, PCR_FIRMWARE, PCR_LOCAL_CA_DB,
    PCR_OPTION_ROMS, PCR_SECURE_BOOT_POLICY, PCR_UKI_PROFILE, verify_attestation_gate,
};
pub use bpf_lsm::{
    BpfLsmAccess, BpfLsmDecision, BpfLsmHook, BpfLsmPolicyState, LsmDenyReason, ProcessClass,
    evaluate_lsm_hook,
};
pub use policy::{
    EacCmdlineReport, EacKernelBaseline, LockdownMode, PolicyViolation, evaluate_baseline,
    monotonic_lockdown_transition, parse_and_validate_cmdline,
};

/// Schema identifier for serialized `elysian-eac` policy reports.
pub const EAC_SCHEMA_VERSION: u32 = 1;

/// Unified error type returned by `eac-lockdown` policy and attestation checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacError {
    /// A requested lockdown transition attempted to downgrade enforcement.
    LockdownDowngrade,
    /// A required kernel baseline invariant is missing or weakened.
    Baseline(PolicyViolation),
    /// A kernel command line is missing a required token, contains a conflicting
    /// duplicate, or enables a forbidden override.
    CmdlineRejected(CmdlineError),
    /// A pre-enrollment attestation quote failed structural/PCR validation.
    AttestationDenied(AttestationError),
}

/// Reason a kernel command line failed `elysian-eac` validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdlineError {
    /// Required `lockdown=integrity` or `lockdown=confidentiality` is missing.
    MissingLockdown,
    /// Forbidden or unrecognized `lockdown=` value.
    InvalidLockdown,
    /// Required `module.sig_enforce=1` is missing.
    MissingModuleSigEnforce,
    /// Forbidden or unrecognized `module.sig_enforce=` value.
    InvalidModuleSigEnforce,
    /// Required `kexec_load_disabled=1` is missing.
    MissingKexecDisabled,
    /// Forbidden or unrecognized `kexec_load_disabled=` value.
    InvalidKexecDisabled,
    /// Required `iommu.passthrough=0` is missing.
    MissingIommuNoPassthrough,
    /// Forbidden `iommu.passthrough=1` or `iommu=pt` value.
    IommuPassthroughForbidden,
    /// Forbidden debug or firmware-bypass parameter (`debugfs=on`, `efi=novars`).
    ForbiddenOverride,
    /// Conflicting duplicate setting for the same key.
    ConflictingDuplicate,
}

/// Reason an attestation quote failed `elysian-eac` pre-enrollment checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationError {
    /// UEFI Secure Boot is not enabled.
    SecureBootDisabled,
    /// One or more required TPM2 PCR indices are absent from the quote mask.
    MissingRequiredPcrs,
    /// At least one required PCR digest is all-zero (unextended or stubbed).
    ZeroPcrDigest,
    /// Quote signature did not verify against the enrolled AK / CA chain.
    InvalidSignature,
    /// Quote nonce is stale or replayed.
    StaleNonce,
    /// Observed anti-rollback policy epoch is below the required floor.
    EpochTooLow,
}
