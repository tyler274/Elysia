//! Proprietary driver containment: TCB taint boundary & `PhiLia093` module signing (`DAB-383`).
//!
//! Pure-safe `#![no_std]`, zero-dependency policy enforcing:
//! - Monotonic kernel taint flags ([`TaintFlags`], [`AtomicTaintState`]) where
//!   bits set via bitwise OR can never be cleared.
//! - Structured `PhiLia093` detached module-signature envelopes
//!   ([`Philia093ModuleSignature`]) with strict little-endian bounds checking,
//!   algorithm tags (`Ed25519`, `ECDSA-P384`, `ML-DSA-65`), CRL/revocation checks,
//!   and anti-rollback SVN verification.
//! - Fail-closed admission matrix ([`evaluate_module_admission`]) across
//!   [`LockdownMode`] and Secure Boot.
//! - [`TcbBoundaryGuard`] denying privileged TCB capabilities to quarantined
//!   proprietary or rejected modules and latching taint on violation.

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

/// Magic prefix identifying a `PhiLia093` detached module-signature envelope.
pub const MODULE_SIG_MAGIC: [u8; 8] = *b"ELYSMOD1";
/// Supported `PhiLia093` module-signature envelope format version.
pub const MODULE_SIG_VERSION: u16 = 1;
/// Fixed header length preceding variable signature bytes (`8+2+1+1+4+8+8+32+2`).
pub const MODULE_SIG_HEADER_LEN: usize = 66;
/// Maximum permitted detached signature byte length (covers `ML-DSA-65` 3309 B).
pub const MAX_MODULE_SIG_LEN: usize = 4096;

/// Monotonic kernel/driver taint bitset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaintFlags(u64);

impl TaintFlags {
    /// No taint bits set.
    pub const NONE: Self = Self(0);
    /// Proprietary / closed-source module loaded.
    pub const PROPRIETARY: Self = Self(1 << 0);
    /// Out-of-tree module loaded.
    pub const OUT_OF_TREE: Self = Self(1 << 1);
    /// Unsigned module loaded (permitted only when lockdown and Secure Boot are off).
    pub const UNSIGNED: Self = Self(1 << 2);
    /// Force-loaded module bypassing version/vermagic checks.
    pub const FORCE_LOADED: Self = Self(1 << 3);
    /// Module caused an IOMMU `IO_PAGE_FAULT` or DMA violation.
    pub const DMA_FAULTED: Self = Self(1 << 4);
    /// Module triggered a CFI or TCB boundary violation.
    pub const CFI_VIOLATED: Self = Self(1 << 5);
    /// Module overrode platform ACPI tables.
    pub const OVERRIDE_ACPI: Self = Self(1 << 6);
    /// Staging / experimental driver loaded.
    pub const STAGING: Self = Self(1 << 7);

    /// Returns the raw 64-bit mask.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Combines two taint masks (monotonic union).
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` when all bits in `flag` are set in `self`.
    #[inline]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Returns `true` when no taint bits are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Atomic monotonic taint register. Once set, no API clears any taint bit.
#[derive(Debug, Default)]
pub struct AtomicTaintState {
    bits: AtomicU64,
}

impl AtomicTaintState {
    /// Creates a clean (untainted) register.
    pub const fn new() -> Self {
        Self {
            bits: AtomicU64::new(0),
        }
    }

    /// Atomically sets all bits in `flags`, returning the resulting bitset.
    #[inline]
    pub fn add(&self, flags: TaintFlags) -> TaintFlags {
        let prev = self.bits.fetch_or(flags.0, Ordering::AcqRel);
        TaintFlags(prev | flags.0)
    }

    /// Returns the current taint bitset.
    #[inline]
    pub fn load(&self) -> TaintFlags {
        TaintFlags(self.bits.load(Ordering::Acquire))
    }
}

/// Kernel lockdown mode governing module admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockdownMode {
    /// No lockdown restrictions (unsigned still taints).
    Off,
    /// Integrity lockdown: unsigned modules and unauthenticated updates rejected.
    Integrity,
    /// Confidentiality lockdown: proprietary/tainted modules strictly rejected.
    Confidentiality,
}

/// Trust tier assigned to an admitted kernel module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustTier {
    /// First-party core kernel module signed by the `PhiLia093` core key.
    CoreSigned,
    /// First-party non-core module signed by the `PhiLia093` platform key.
    FirstPartySigned,
    /// Open-source third-party module signed by an enrolled MOK/vendor key.
    ThirdPartySigned,
    /// Proprietary module strictly isolated behind AMD-Vi IOMMU quarantine.
    QuarantinedProprietary,
    /// Admission denied (never loaded).
    Rejected,
}

/// Digest algorithm used inside [`Philia093ModuleSignature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DigestAlgorithm {
    /// SHA-256 (32-byte digest).
    Sha256 = 1,
    /// SHA-384 (truncated/domain-tagged slot).
    Sha384 = 2,
    /// SHA-512 (truncated/domain-tagged slot).
    Sha512 = 3,
}

/// Signature algorithm used inside [`Philia093ModuleSignature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SigAlgorithm {
    /// Ed25519 (RFC 8032).
    Ed25519 = 1,
    /// ECDSA over NIST P-384.
    EcdsaP384 = 2,
    /// Post-quantum ML-DSA-65 (FIPS 204).
    MlDsa65 = 3,
}

/// Revocation / enrollment status of the signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyTrustStatus {
    /// Enrolled core `PhiLia093` kernel signing key.
    TrustedCore,
    /// Enrolled first-party platform signing key.
    TrustedFirstParty,
    /// Enrolled third-party vendor / MOK signing key.
    TrustedThirdParty,
    /// Key is revoked in CRL / `dbx`.
    Revoked,
    /// Key is not enrolled.
    Unknown,
}

/// Errors returned by module-signature parsing, admission, or boundary checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainmentError {
    /// Signature envelope header is malformed, truncated, or has trailing bytes.
    MalformedSignatureEnvelope,
    /// Signing key is revoked in CRL / `dbx`.
    KeyRevoked,
    /// Cryptographic signature verification failed.
    InvalidSignature,
    /// Module content digest does not match the signed digest.
    DigestMismatch,
    /// Module security version number is lower than the fused minimum (`rollback`).
    SvnRollback,
    /// Unsigned or unknown-key module denied under Secure Boot or lockdown.
    UnsignedModuleDenied,
    /// Proprietary module denied under `LockdownMode::Confidentiality`.
    ProprietaryDeniedInConfidentiality,
    /// Quarantined or rejected module attempted a privileged TCB capability.
    TcbBoundaryViolation,
}

/// Parsed `PhiLia093` detached module-signature envelope header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Philia093ModuleSignature {
    /// Format version (must equal [`MODULE_SIG_VERSION`]).
    pub version: u16,
    /// Digest algorithm tag.
    pub digest_alg: DigestAlgorithm,
    /// Signature algorithm tag.
    pub sig_alg: SigAlgorithm,
    /// Anti-rollback Security Version Number.
    pub svn: u32,
    /// Signing key identifier (truncated SHA-256 fingerprint).
    pub key_id: u64,
    /// Signed payload length in bytes.
    pub payload_len: u64,
    /// Expected 32-byte digest prefix.
    pub digest: [u8; 32],
    /// Byte length of the trailing detached signature payload.
    pub sig_len: u16,
}

impl Philia093ModuleSignature {
    /// Decodes a canonical little-endian envelope and returns the parsed header
    /// plus the exact detached signature byte slice (rejecting trailing bytes).
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), ContainmentError> {
        if bytes.len() < MODULE_SIG_HEADER_LEN {
            return Err(ContainmentError::MalformedSignatureEnvelope);
        }
        if bytes[0..8] != MODULE_SIG_MAGIC {
            return Err(ContainmentError::MalformedSignatureEnvelope);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != MODULE_SIG_VERSION {
            return Err(ContainmentError::MalformedSignatureEnvelope);
        }
        let digest_alg = match bytes[10] {
            1 => DigestAlgorithm::Sha256,
            2 => DigestAlgorithm::Sha384,
            3 => DigestAlgorithm::Sha512,
            _ => return Err(ContainmentError::MalformedSignatureEnvelope),
        };
        let sig_alg = match bytes[11] {
            1 => SigAlgorithm::Ed25519,
            2 => SigAlgorithm::EcdsaP384,
            3 => SigAlgorithm::MlDsa65,
            _ => return Err(ContainmentError::MalformedSignatureEnvelope),
        };
        let svn = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let key_id = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let payload_len = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[32..64]);
        let sig_len = u16::from_le_bytes([bytes[64], bytes[65]]);
        let sig_len_usize = sig_len as usize;
        if sig_len_usize == 0 || sig_len_usize > MAX_MODULE_SIG_LEN {
            return Err(ContainmentError::MalformedSignatureEnvelope);
        }
        let total = MODULE_SIG_HEADER_LEN
            .checked_add(sig_len_usize)
            .ok_or(ContainmentError::MalformedSignatureEnvelope)?;
        if bytes.len() != total {
            return Err(ContainmentError::MalformedSignatureEnvelope);
        }
        Ok((
            Self {
                version,
                digest_alg,
                sig_alg,
                svn,
                key_id,
                payload_len,
                digest,
                sig_len,
            },
            &bytes[MODULE_SIG_HEADER_LEN..total],
        ))
    }

    /// Encodes the header into a fixed 66-byte little-endian array.
    pub fn encode_header(&self) -> [u8; MODULE_SIG_HEADER_LEN] {
        let mut out = [0u8; MODULE_SIG_HEADER_LEN];
        out[0..8].copy_from_slice(&MODULE_SIG_MAGIC);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10] = self.digest_alg as u8;
        out[11] = self.sig_alg as u8;
        out[12..16].copy_from_slice(&self.svn.to_le_bytes());
        out[16..24].copy_from_slice(&self.key_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.payload_len.to_le_bytes());
        out[32..64].copy_from_slice(&self.digest);
        out[64..66].copy_from_slice(&self.sig_len.to_le_bytes());
        out
    }
}

/// Inputs to the fail-closed module admission policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleLoadRequest {
    /// `true` if a detached `PhiLia093` signature envelope was supplied.
    pub signature_present: bool,
    /// `true` if cryptographic signature verification succeeded.
    pub signature_valid: bool,
    /// `true` if module content digest matches the signed digest.
    pub digest_matches: bool,
    /// Revocation / enrollment status of the signing key.
    pub key_status: KeyTrustStatus,
    /// Security Version Number carried in the signature envelope.
    pub svn: u32,
    /// Minimum fused / enrolled Security Version Number.
    pub min_fused_svn: u32,
    /// `true` if the module declares a proprietary / non-free license.
    pub proprietary: bool,
    /// `true` if the module was built out of tree.
    pub out_of_tree: bool,
    /// `true` if force-load flags were passed.
    pub force_load: bool,
}

/// Result of admitting a module through [`evaluate_module_admission`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleAdmission {
    /// Assigned runtime trust tier (never [`TrustTier::Rejected`]).
    pub tier: TrustTier,
    /// Taint flags that must be ORed into the global [`AtomicTaintState`].
    pub taint: TaintFlags,
    /// `true` when the module MUST be placed inside a strict AMD-Vi quarantine domain.
    pub requires_iommu_quarantine: bool,
}

/// Evaluates whether a kernel module may load under `lockdown` and `secure_boot`.
///
/// Guarantees:
/// - Revoked key, invalid signature, digest mismatch, or SVN rollback ALWAYS
///   fails closed regardless of `lockdown` or `secure_boot`.
/// - Unsigned or unknown-key modules ALWAYS fail closed when `secure_boot` is
///   `true` or `lockdown != LockdownMode::Off`.
/// - Proprietary modules NEVER attain [`TrustTier::CoreSigned`] and ALWAYS
///   require AMD-Vi IOMMU quarantine (and are denied under `Confidentiality`).
pub const fn evaluate_module_admission(
    lockdown: LockdownMode,
    secure_boot: bool,
    req: &ModuleLoadRequest,
) -> Result<ModuleAdmission, ContainmentError> {
    let mut taint = TaintFlags::NONE;
    if req.proprietary {
        taint = taint.union(TaintFlags::PROPRIETARY);
    }
    if req.out_of_tree {
        taint = taint.union(TaintFlags::OUT_OF_TREE);
    }
    if req.force_load {
        taint = taint.union(TaintFlags::FORCE_LOADED);
    }

    if req.signature_present {
        if matches!(req.key_status, KeyTrustStatus::Revoked) {
            return Err(ContainmentError::KeyRevoked);
        }
        if !req.signature_valid {
            return Err(ContainmentError::InvalidSignature);
        }
        if !req.digest_matches {
            return Err(ContainmentError::DigestMismatch);
        }
        if req.svn < req.min_fused_svn {
            return Err(ContainmentError::SvnRollback);
        }
    }

    let strict = secure_boot || !matches!(lockdown, LockdownMode::Off);
    let trusted_key = matches!(
        req.key_status,
        KeyTrustStatus::TrustedCore
            | KeyTrustStatus::TrustedFirstParty
            | KeyTrustStatus::TrustedThirdParty
    );

    if (!req.signature_present || !trusted_key) && strict {
        return Err(ContainmentError::UnsignedModuleDenied);
    }

    if !req.signature_present || !trusted_key {
        taint = taint.union(TaintFlags::UNSIGNED);
    }

    if req.proprietary {
        if matches!(lockdown, LockdownMode::Confidentiality) {
            return Err(ContainmentError::ProprietaryDeniedInConfidentiality);
        }
        return Ok(ModuleAdmission {
            tier: TrustTier::QuarantinedProprietary,
            taint,
            requires_iommu_quarantine: true,
        });
    }

    let tier = if !req.signature_present {
        TrustTier::QuarantinedProprietary
    } else {
        match req.key_status {
            KeyTrustStatus::TrustedCore => TrustTier::CoreSigned,
            KeyTrustStatus::TrustedFirstParty => TrustTier::FirstPartySigned,
            KeyTrustStatus::TrustedThirdParty => TrustTier::ThirdPartySigned,
            KeyTrustStatus::Revoked | KeyTrustStatus::Unknown => TrustTier::QuarantinedProprietary,
        }
    };

    let requires_iommu_quarantine = matches!(
        tier,
        TrustTier::QuarantinedProprietary | TrustTier::ThirdPartySigned
    );
    Ok(ModuleAdmission {
        tier,
        taint,
        requires_iommu_quarantine,
    })
}

/// Capabilities gated by the TCB taint boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcbCapability {
    /// Writes to the kernel direct physical map.
    DirectMapWrite,
    /// Modifications to page tables (`CR3` / PTEs).
    PageTableModify,
    /// Raw MSR writes.
    MsrWrite,
    /// Raw physical-memory reads/writes outside owned BAR/DMA.
    PhysicalMemoryRaw,
    /// Access to `PhiLia093` / VTL1 / kernel cryptographic key material.
    CryptoKeyAccess,
    /// Request to disable or bypass the AMD-Vi IOMMU.
    IommuBypass,
    /// Safe IOMMU-isolated DMA buffer request.
    SafeDmaRequest,
    /// Access to the device's own mapped PCIe MMIO BAR.
    MmioBarAccess,
}

/// Enforces the TCB boundary between signed core code and quarantined modules.
pub struct TcbBoundaryGuard;

impl TcbBoundaryGuard {
    /// Checks whether a module at `tier` may exercise `cap`, latching
    /// [`TaintFlags::CFI_VIOLATED`] into `taint` on any denied privileged attempt.
    pub fn check_capability(
        tier: TrustTier,
        cap: TcbCapability,
        taint: &AtomicTaintState,
    ) -> Result<(), ContainmentError> {
        let privileged = !matches!(
            cap,
            TcbCapability::SafeDmaRequest | TcbCapability::MmioBarAccess
        );
        match tier {
            TrustTier::CoreSigned | TrustTier::FirstPartySigned => Ok(()),
            TrustTier::ThirdPartySigned
                if !matches!(
                    cap,
                    TcbCapability::CryptoKeyAccess | TcbCapability::IommuBypass
                ) =>
            {
                Ok(())
            }
            TrustTier::QuarantinedProprietary
            | TrustTier::Rejected
            | TrustTier::ThirdPartySigned => {
                if privileged {
                    taint.add(TaintFlags::CFI_VIOLATED);
                    Err(ContainmentError::TcbBoundaryViolation)
                } else if matches!(tier, TrustTier::Rejected) {
                    Err(ContainmentError::TcbBoundaryViolation)
                } else {
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_signed_req() -> ModuleLoadRequest {
        ModuleLoadRequest {
            signature_present: true,
            signature_valid: true,
            digest_matches: true,
            key_status: KeyTrustStatus::TrustedCore,
            svn: 3,
            min_fused_svn: 2,
            proprietary: false,
            out_of_tree: false,
            force_load: false,
        }
    }

    #[test]
    fn signature_envelope_roundtrip_and_malformed_rejection() {
        let env = Philia093ModuleSignature {
            version: MODULE_SIG_VERSION,
            digest_alg: DigestAlgorithm::Sha256,
            sig_alg: SigAlgorithm::MlDsa65,
            svn: 7,
            key_id: 0x0102_0304_0506_0708,
            payload_len: 16384,
            digest: [0xAB; 32],
            sig_len: 4,
        };
        let mut buf = [0u8; MODULE_SIG_HEADER_LEN + 4];
        buf[..MODULE_SIG_HEADER_LEN].copy_from_slice(&env.encode_header());
        buf[MODULE_SIG_HEADER_LEN..].copy_from_slice(&[1, 2, 3, 4]);

        let (parsed, sig) = Philia093ModuleSignature::decode(&buf).unwrap();
        assert_eq!(parsed, env);
        assert_eq!(sig, &[1, 2, 3, 4]);

        // Truncated rejected.
        assert_eq!(
            Philia093ModuleSignature::decode(&buf[..MODULE_SIG_HEADER_LEN - 1]),
            Err(ContainmentError::MalformedSignatureEnvelope)
        );
        // Trailing byte rejected.
        let mut extra = [0u8; MODULE_SIG_HEADER_LEN + 5];
        extra[..buf.len()].copy_from_slice(&buf);
        assert_eq!(
            Philia093ModuleSignature::decode(&extra),
            Err(ContainmentError::MalformedSignatureEnvelope)
        );
        // Bad magic rejected.
        buf[0] ^= 0xFF;
        assert_eq!(
            Philia093ModuleSignature::decode(&buf),
            Err(ContainmentError::MalformedSignatureEnvelope)
        );
    }

    #[test]
    fn admission_matrix_fails_closed() {
        let req = base_signed_req();
        let ok = evaluate_module_admission(LockdownMode::Confidentiality, true, &req).unwrap();
        assert_eq!(ok.tier, TrustTier::CoreSigned);
        assert!(!ok.requires_iommu_quarantine);
        assert!(ok.taint.is_empty());

        let mut revoked = req;
        revoked.key_status = KeyTrustStatus::Revoked;
        assert_eq!(
            evaluate_module_admission(LockdownMode::Off, false, &revoked),
            Err(ContainmentError::KeyRevoked)
        );

        let mut rollback = req;
        rollback.svn = 1;
        assert_eq!(
            evaluate_module_admission(LockdownMode::Off, false, &rollback),
            Err(ContainmentError::SvnRollback)
        );

        let mut unsigned = req;
        unsigned.signature_present = false;
        assert_eq!(
            evaluate_module_admission(LockdownMode::Integrity, false, &unsigned),
            Err(ContainmentError::UnsignedModuleDenied)
        );
        assert_eq!(
            evaluate_module_admission(LockdownMode::Off, true, &unsigned),
            Err(ContainmentError::UnsignedModuleDenied)
        );

        let mut prop = req;
        prop.proprietary = true;
        prop.out_of_tree = true;
        assert_eq!(
            evaluate_module_admission(LockdownMode::Confidentiality, true, &prop),
            Err(ContainmentError::ProprietaryDeniedInConfidentiality)
        );
        let adm = evaluate_module_admission(LockdownMode::Integrity, true, &prop).unwrap();
        assert_eq!(adm.tier, TrustTier::QuarantinedProprietary);
        assert!(adm.requires_iommu_quarantine);
        assert!(adm.taint.contains(TaintFlags::PROPRIETARY));
        assert!(adm.taint.contains(TaintFlags::OUT_OF_TREE));
    }

    #[test]
    fn tcb_boundary_denies_privileged_ops_and_taints_monotonically() {
        let taint = AtomicTaintState::new();
        assert!(
            TcbBoundaryGuard::check_capability(
                TrustTier::QuarantinedProprietary,
                TcbCapability::SafeDmaRequest,
                &taint
            )
            .is_ok()
        );
        assert!(
            TcbBoundaryGuard::check_capability(
                TrustTier::QuarantinedProprietary,
                TcbCapability::MmioBarAccess,
                &taint
            )
            .is_ok()
        );
        assert!(taint.load().is_empty());

        for cap in [
            TcbCapability::DirectMapWrite,
            TcbCapability::PageTableModify,
            TcbCapability::MsrWrite,
            TcbCapability::PhysicalMemoryRaw,
            TcbCapability::CryptoKeyAccess,
            TcbCapability::IommuBypass,
        ] {
            assert_eq!(
                TcbBoundaryGuard::check_capability(TrustTier::QuarantinedProprietary, cap, &taint),
                Err(ContainmentError::TcbBoundaryViolation)
            );
        }
        assert!(taint.load().contains(TaintFlags::CFI_VIOLATED));
    }
}
