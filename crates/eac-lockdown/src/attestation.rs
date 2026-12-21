//! Pre-enrollment TPM2 PCR and attestation-quote gate for `elysian-eac`.
//!
//! Performs purely structural validation without embedding any keys,
//! certificates, or signing secrets.

use crate::{AttestationError, EacError};

/// Firmware / CRTM measurement PCR index.
pub const PCR_FIRMWARE: u32 = 0;
/// Option ROM measurement PCR index.
pub const PCR_OPTION_ROMS: u32 = 2;
/// Bootloader measurement PCR index.
pub const PCR_BOOT_LOADER: u32 = 4;
/// UEFI Secure Boot policy and enrolled DB/KEK/PK state PCR index.
pub const PCR_SECURE_BOOT_POLICY: u32 = 7;
/// Elysia UKI / `elysian-eac` profile measurement PCR index.
pub const PCR_UKI_PROFILE: u32 = 11;
/// Local CA / enrolled DB key measurement PCR index.
pub const PCR_LOCAL_CA_DB: u32 = 14;

/// Bitmask of all TPM2 PCRs required by `elysian-eac` attestation.
pub const PCR_BITMAP_REQUIRED: u32 = (1u32 << PCR_FIRMWARE)
    | (1u32 << PCR_OPTION_ROMS)
    | (1u32 << PCR_BOOT_LOADER)
    | (1u32 << PCR_SECURE_BOOT_POLICY)
    | (1u32 << PCR_UKI_PROFILE)
    | (1u32 << PCR_LOCAL_CA_DB);

/// Inputs checked by the `elysian-eac` pre-enrollment attestation gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestationQuoteCheck {
    /// Whether UEFI Secure Boot verified the active boot path.
    pub secure_boot_enabled: bool,
    /// Bitmask of PCRs included and signed in the TPM2 quote.
    pub pcr_mask: u32,
    /// Whether every required PCR digest in the quote is non-zero.
    pub non_zero_pcr_digests: bool,
    /// Whether the quote signature verified against an enrolled AK / CA chain.
    pub signature_verified: bool,
    /// Whether the verifier-supplied nonce matches and is fresh.
    pub nonce_fresh: bool,
    /// Minimum accepted anti-rollback policy epoch (`>= 1`).
    pub min_epoch: u32,
    /// Observed anti-rollback policy epoch from the attested bundle.
    pub observed_epoch: u32,
}

/// Validates a pre-enrollment attestation quote with fail-closed semantics.
pub const fn verify_attestation_gate(quote: &AttestationQuoteCheck) -> Result<(), EacError> {
    if !quote.secure_boot_enabled {
        return Err(EacError::AttestationDenied(
            AttestationError::SecureBootDisabled,
        ));
    }
    if (quote.pcr_mask & PCR_BITMAP_REQUIRED) != PCR_BITMAP_REQUIRED {
        return Err(EacError::AttestationDenied(
            AttestationError::MissingRequiredPcrs,
        ));
    }
    if !quote.non_zero_pcr_digests {
        return Err(EacError::AttestationDenied(AttestationError::ZeroPcrDigest));
    }
    if !quote.signature_verified {
        return Err(EacError::AttestationDenied(
            AttestationError::InvalidSignature,
        ));
    }
    if !quote.nonce_fresh {
        return Err(EacError::AttestationDenied(AttestationError::StaleNonce));
    }
    if quote.min_epoch == 0 || quote.observed_epoch < quote.min_epoch {
        return Err(EacError::AttestationDenied(AttestationError::EpochTooLow));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_quote() -> AttestationQuoteCheck {
        AttestationQuoteCheck {
            secure_boot_enabled: true,
            pcr_mask: PCR_BITMAP_REQUIRED,
            non_zero_pcr_digests: true,
            signature_verified: true,
            nonce_fresh: true,
            min_epoch: 1,
            observed_epoch: 2,
        }
    }

    #[test]
    fn attestation_gate_accepts_complete_quote_and_rejects_every_gap() {
        assert_eq!(verify_attestation_gate(&valid_quote()), Ok(()));

        let mut q = valid_quote();
        q.secure_boot_enabled = false;
        assert_eq!(
            verify_attestation_gate(&q),
            Err(EacError::AttestationDenied(
                AttestationError::SecureBootDisabled
            ))
        );

        let mut q = valid_quote();
        q.pcr_mask &= !(1u32 << PCR_UKI_PROFILE);
        assert_eq!(
            verify_attestation_gate(&q),
            Err(EacError::AttestationDenied(
                AttestationError::MissingRequiredPcrs
            ))
        );

        let mut q = valid_quote();
        q.non_zero_pcr_digests = false;
        assert_eq!(
            verify_attestation_gate(&q),
            Err(EacError::AttestationDenied(AttestationError::ZeroPcrDigest))
        );

        let mut q = valid_quote();
        q.signature_verified = false;
        assert_eq!(
            verify_attestation_gate(&q),
            Err(EacError::AttestationDenied(
                AttestationError::InvalidSignature
            ))
        );

        let mut q = valid_quote();
        q.nonce_fresh = false;
        assert_eq!(
            verify_attestation_gate(&q),
            Err(EacError::AttestationDenied(AttestationError::StaleNonce))
        );

        let mut q = valid_quote();
        q.observed_epoch = 0;
        assert_eq!(
            verify_attestation_gate(&q),
            Err(EacError::AttestationDenied(AttestationError::EpochTooLow))
        );
    }
}
