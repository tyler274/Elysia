//! Signed FPGA bitstream envelope (`ELYSFPGA`, 176 bytes) with Ed25519
//! signature, SHA-384 payload digest, monotonic anti-rollback epoch, and
//! TPM2 PCR measurement binding.

use crate::crypto::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, SHA384_LEN, ct_eq, ed25519_verify, sha384, sha384_pair,
};

/// Magic identifier tagging an `ELYSFPGA` signed bitstream envelope header.
pub const FPGA_ENV_MAGIC: [u8; 8] = *b"ELYSFPGA";

/// Supported schema version for `ELYSFPGA` envelopes.
pub const FPGA_ENV_SCHEMA_V1: u16 = 1;

/// Exact byte length of the serialized `ELYSFPGA` header (including 64-byte signature).
pub const FPGA_ENV_HEADER_LEN: usize = 176;

/// Signed prefix length (`header[0..112]`) covered by the Ed25519 signature.
pub const FPGA_ENV_SIGNED_LEN: usize = 112;

/// Maximum permitted bitstream payload size (64 MiB).
pub const FPGA_MAX_BITSTREAM_BYTES: usize = 64 * 1024 * 1024;

/// Maximum valid TPM2 PCR index (`0..=23`).
pub const FPGA_MAX_PCR_INDEX: u32 = 23;

/// Default TPM2 PCR index bound to FPGA bitstream measurements.
pub const FPGA_DEFAULT_PCR_INDEX: u32 = 16;

/// Envelope flag: bitstream targets a Partial Reconfiguration (PR/DFX) region.
pub const FPGA_ENV_FLAG_PARTIAL: u16 = 0x0001;

/// Mask of all recognized envelope flag bits in schema v1.
pub const FPGA_ENV_FLAGS_KNOWN_MASK: u16 = 0x0001;

/// Validation and verification errors for signed bitstream envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Header length did not match [`FPGA_ENV_HEADER_LEN`].
    BadHeaderLength,
    /// Magic bytes did not match [`FPGA_ENV_MAGIC`].
    BadMagic,
    /// Schema version did not match [`FPGA_ENV_SCHEMA_V1`].
    UnsupportedSchema,
    /// Unknown flag bits were set outside [`FPGA_ENV_FLAGS_KNOWN_MASK`].
    InvalidFlags,
    /// Partial Reconfiguration bitstream disallowed by trust-anchor policy.
    PartialReconfigDisallowed,
    /// Payload length was zero, exceeded [`FPGA_MAX_BITSTREAM_BYTES`], or mismatched slice length.
    InvalidPayloadLen,
    /// TPM2 PCR index exceeded [`FPGA_MAX_PCR_INDEX`] or was disallowed by policy mask.
    InvalidPcrIndex,
    /// Candidate anti-rollback epoch was strictly lower than the monotonic floor.
    RollbackRejected,
    /// Signer public key was all zeros or did not match the pinned trust anchor.
    UntrustedSigner,
    /// Computed SHA-384 payload digest did not match the envelope header.
    DigestMismatch,
    /// Ed25519 signature verification failed.
    BadSignature,
}

/// Pinned trust-anchor policy governing bitstream acceptance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    /// Pinned Ed25519 public key (must be non-zero).
    pub pubkey: [u8; ED25519_PUBKEY_LEN],
    /// Monotonic anti-rollback epoch floor.
    pub min_anti_rollback_epoch: u64,
    /// Bitmask of allowed TPM2 PCR indices (`bit i` allows PCR `i`, `0..=23`).
    pub allowed_pcr_mask: u32,
    /// Whether Partial Reconfiguration (`FPGA_ENV_FLAG_PARTIAL`) bitstreams are permitted.
    pub allow_partial_reconfig: bool,
}

/// Parsed `ELYSFPGA` envelope header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitstreamHeader {
    /// Envelope flags (`FPGA_ENV_FLAG_*`).
    pub flags: u16,
    /// Target FPGA region ID (`0` for full device configuration).
    pub region_id: u32,
    /// Monotonic anti-rollback epoch.
    pub anti_rollback_epoch: u64,
    /// Exact payload length in bytes.
    pub payload_len: u32,
    /// Target TPM2 PCR index (`0..=23`).
    pub tpm2_pcr_index: u32,
    /// SHA-384 digest over the raw bitstream payload.
    pub payload_sha384: [u8; SHA384_LEN],
    /// Ed25519 signer public key.
    pub signer_pubkey: [u8; ED25519_PUBKEY_LEN],
    /// Ed25519 signature over canonical header bytes `[0..112]`.
    pub signature: [u8; ED25519_SIG_LEN],
}

impl BitstreamHeader {
    /// Returns `true` if this envelope targets Partial Reconfiguration (PR/DFX).
    #[must_use]
    pub const fn is_partial(&self) -> bool {
        (self.flags & FPGA_ENV_FLAG_PARTIAL) != 0
    }

    /// Parses and structurally validates a 176-byte `ELYSFPGA` envelope header.
    pub fn parse(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() != FPGA_ENV_HEADER_LEN {
            return Err(EnvelopeError::BadHeaderLength);
        }
        if bytes[0..8] != FPGA_ENV_MAGIC {
            return Err(EnvelopeError::BadMagic);
        }
        let schema = u16::from_le_bytes([bytes[8], bytes[9]]);
        if schema != FPGA_ENV_SCHEMA_V1 {
            return Err(EnvelopeError::UnsupportedSchema);
        }
        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        if flags & !FPGA_ENV_FLAGS_KNOWN_MASK != 0 {
            return Err(EnvelopeError::InvalidFlags);
        }
        let region_id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let anti_rollback_epoch = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let payload_len = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if payload_len == 0 || (payload_len as usize) > FPGA_MAX_BITSTREAM_BYTES {
            return Err(EnvelopeError::InvalidPayloadLen);
        }
        let tpm2_pcr_index = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if tpm2_pcr_index > FPGA_MAX_PCR_INDEX {
            return Err(EnvelopeError::InvalidPcrIndex);
        }
        let mut payload_sha384 = [0u8; SHA384_LEN];
        payload_sha384.copy_from_slice(&bytes[32..80]);
        let mut signer_pubkey = [0u8; ED25519_PUBKEY_LEN];
        signer_pubkey.copy_from_slice(&bytes[80..112]);
        let mut signature = [0u8; ED25519_SIG_LEN];
        signature.copy_from_slice(&bytes[112..176]);
        Ok(Self {
            flags,
            region_id,
            anti_rollback_epoch,
            payload_len,
            tpm2_pcr_index,
            payload_sha384,
            signer_pubkey,
            signature,
        })
    }

    /// Serializes the canonical 112-byte signed header prefix (`header[0..112]`).
    #[must_use]
    pub fn signed_prefix(&self) -> [u8; FPGA_ENV_SIGNED_LEN] {
        let mut out = [0u8; FPGA_ENV_SIGNED_LEN];
        out[0..8].copy_from_slice(&FPGA_ENV_MAGIC);
        out[8..10].copy_from_slice(&FPGA_ENV_SCHEMA_V1.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.region_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.anti_rollback_epoch.to_le_bytes());
        out[24..28].copy_from_slice(&self.payload_len.to_le_bytes());
        out[28..32].copy_from_slice(&self.tpm2_pcr_index.to_le_bytes());
        out[32..80].copy_from_slice(&self.payload_sha384);
        out[80..112].copy_from_slice(&self.signer_pubkey);
        out
    }

    /// Serializes the full 176-byte `ELYSFPGA` envelope header.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FPGA_ENV_HEADER_LEN] {
        let mut out = [0u8; FPGA_ENV_HEADER_LEN];
        out[0..FPGA_ENV_SIGNED_LEN].copy_from_slice(&self.signed_prefix());
        out[FPGA_ENV_SIGNED_LEN..FPGA_ENV_HEADER_LEN].copy_from_slice(&self.signature);
        out
    }
}

/// Verified bitstream descriptor produced after full signature, digest,
/// anti-rollback, and TPM2 PCR policy validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedBitstream {
    /// Target FPGA region ID.
    pub region_id: u32,
    /// `true` when verified as a Partial Reconfiguration (PR/DFX) image.
    pub is_partial: bool,
    /// Verified anti-rollback epoch.
    pub epoch: u64,
    /// Verified payload byte length.
    pub payload_len: usize,
    /// Verified payload SHA-384 digest.
    pub payload_sha384: [u8; SHA384_LEN],
    /// TPM2 PCR index bound to this bitstream.
    pub tpm2_pcr_index: u32,
    /// Expected post-extend TPM2 PCR digest (`sha384(current_pcr || payload_sha384)`).
    pub extended_pcr_sha384: [u8; SHA384_LEN],
}

/// Computes the standard SHA-384 TPM2 PCR extend value: `sha384(current_pcr || measurement)`.
#[must_use]
pub fn compute_pcr_extend_sha384(
    current_pcr: &[u8; SHA384_LEN],
    measurement: &[u8; SHA384_LEN],
) -> [u8; SHA384_LEN] {
    sha384_pair(current_pcr, measurement)
}

/// Returns `true` if `candidate_epoch` satisfies the monotonic anti-rollback floor.
#[must_use]
pub const fn check_anti_rollback(floor_epoch: u64, candidate_epoch: u64) -> bool {
    candidate_epoch >= floor_epoch
}

/// Fully verifies an `ELYSFPGA` envelope header and payload against `anchor`.
///
/// Order of checks is fail-closed:
/// 1. Header structural parse (`magic`, `schema`, `flags`, `payload_len`, `pcr_index`).
/// 2. Policy gates (`allow_partial_reconfig`, `allowed_pcr_mask`, `min_anti_rollback_epoch`).
/// 3. Constant-time trust-anchor public key pin check (non-zero).
/// 4. Payload length match and constant-time SHA-384 digest verification.
/// 5. Strict RFC 8032 Ed25519 signature verification over canonical header bytes `[0..112]`.
/// 6. Deterministic TPM2 PCR extend digest computation.
pub fn verify_bitstream_envelope(
    header_bytes: &[u8],
    payload: &[u8],
    anchor: &TrustAnchor,
    current_pcr: &[u8; SHA384_LEN],
) -> Result<VerifiedBitstream, EnvelopeError> {
    let header = BitstreamHeader::parse(header_bytes)?;
    if header.is_partial() && !anchor.allow_partial_reconfig {
        return Err(EnvelopeError::PartialReconfigDisallowed);
    }
    if (anchor.allowed_pcr_mask & (1u32 << header.tpm2_pcr_index)) == 0 {
        return Err(EnvelopeError::InvalidPcrIndex);
    }
    if !check_anti_rollback(anchor.min_anti_rollback_epoch, header.anti_rollback_epoch) {
        return Err(EnvelopeError::RollbackRejected);
    }
    if ct_eq(&anchor.pubkey, &[0u8; ED25519_PUBKEY_LEN])
        || !ct_eq(&header.signer_pubkey, &anchor.pubkey)
    {
        return Err(EnvelopeError::UntrustedSigner);
    }
    if payload.len() != header.payload_len as usize {
        return Err(EnvelopeError::InvalidPayloadLen);
    }
    let digest = sha384(payload);
    if !ct_eq(&digest, &header.payload_sha384) {
        return Err(EnvelopeError::DigestMismatch);
    }
    let mut prefix = [0u8; FPGA_ENV_SIGNED_LEN];
    prefix.copy_from_slice(&header_bytes[0..FPGA_ENV_SIGNED_LEN]);
    if !ed25519_verify(&anchor.pubkey, &prefix, &header.signature) {
        return Err(EnvelopeError::BadSignature);
    }
    let extended_pcr_sha384 = compute_pcr_extend_sha384(current_pcr, &digest);
    Ok(VerifiedBitstream {
        region_id: header.region_id,
        is_partial: header.is_partial(),
        epoch: header.anti_rollback_epoch,
        payload_len: payload.len(),
        payload_sha384: digest,
        tpm2_pcr_index: header.tpm2_pcr_index,
        extended_pcr_sha384,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zero_pcr() -> [u8; SHA384_LEN] {
        [0u8; SHA384_LEN]
    }

    #[test]
    fn header_parse_roundtrip_and_structural_rejections() {
        let h = BitstreamHeader {
            flags: FPGA_ENV_FLAG_PARTIAL,
            region_id: 2,
            anti_rollback_epoch: 11,
            payload_len: 128,
            tpm2_pcr_index: FPGA_DEFAULT_PCR_INDEX,
            payload_sha384: [0xaa; SHA384_LEN],
            signer_pubkey: [0xbb; ED25519_PUBKEY_LEN],
            signature: [0xcc; ED25519_SIG_LEN],
        };
        let wire = h.to_bytes();
        assert_eq!(BitstreamHeader::parse(&wire).unwrap(), h);

        let mut bad_magic = wire;
        bad_magic[0] = b'X';
        assert_eq!(
            BitstreamHeader::parse(&bad_magic),
            Err(EnvelopeError::BadMagic)
        );

        let mut bad_flags = wire;
        bad_flags[10] = 0x02;
        assert_eq!(
            BitstreamHeader::parse(&bad_flags),
            Err(EnvelopeError::InvalidFlags)
        );

        let mut bad_pcr = wire;
        bad_pcr[28] = 24;
        assert_eq!(
            BitstreamHeader::parse(&bad_pcr),
            Err(EnvelopeError::InvalidPcrIndex)
        );
    }

    #[test]
    fn verify_rejects_rollback_untrusted_pcr_and_bad_signature() {
        let payload = b"fpga-test-bitstream";
        let digest = sha384(payload);
        let pubkey = [0x11; ED25519_PUBKEY_LEN];
        let h = BitstreamHeader {
            flags: FPGA_ENV_FLAG_PARTIAL,
            region_id: 1,
            anti_rollback_epoch: 5,
            payload_len: payload.len() as u32,
            tpm2_pcr_index: 16,
            payload_sha384: digest,
            signer_pubkey: pubkey,
            signature: [0x22; ED25519_SIG_LEN],
        };
        let wire = h.to_bytes();

        let anchor_disallow_pr = TrustAnchor {
            pubkey,
            min_anti_rollback_epoch: 5,
            allowed_pcr_mask: 1u32 << 16,
            allow_partial_reconfig: false,
        };
        assert_eq!(
            verify_bitstream_envelope(&wire, payload, &anchor_disallow_pr, &zero_pcr()),
            Err(EnvelopeError::PartialReconfigDisallowed)
        );

        let anchor_rollback = TrustAnchor {
            pubkey,
            min_anti_rollback_epoch: 6,
            allowed_pcr_mask: 1u32 << 16,
            allow_partial_reconfig: true,
        };
        assert_eq!(
            verify_bitstream_envelope(&wire, payload, &anchor_rollback, &zero_pcr()),
            Err(EnvelopeError::RollbackRejected)
        );

        let anchor_bad_pcr = TrustAnchor {
            pubkey,
            min_anti_rollback_epoch: 5,
            allowed_pcr_mask: 1u32 << 15,
            allow_partial_reconfig: true,
        };
        assert_eq!(
            verify_bitstream_envelope(&wire, payload, &anchor_bad_pcr, &zero_pcr()),
            Err(EnvelopeError::InvalidPcrIndex)
        );

        let anchor_wrong_key = TrustAnchor {
            pubkey: [0x99; ED25519_PUBKEY_LEN],
            min_anti_rollback_epoch: 5,
            allowed_pcr_mask: 1u32 << 16,
            allow_partial_reconfig: true,
        };
        assert_eq!(
            verify_bitstream_envelope(&wire, payload, &anchor_wrong_key, &zero_pcr()),
            Err(EnvelopeError::UntrustedSigner)
        );

        let anchor_ok_policy = TrustAnchor {
            pubkey,
            min_anti_rollback_epoch: 5,
            allowed_pcr_mask: 1u32 << 16,
            allow_partial_reconfig: true,
        };
        assert_eq!(
            verify_bitstream_envelope(&wire, payload, &anchor_ok_policy, &zero_pcr()),
            Err(EnvelopeError::BadSignature)
        );
    }
}
