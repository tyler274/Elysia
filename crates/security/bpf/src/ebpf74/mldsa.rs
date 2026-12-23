//! FIPS 204 ML-DSA post-quantum signed eBPF loader envelope validator.

use crate::ebpf74::VerifyError;

/// Magic header identifying a Linux 7.4 PQ-signed eBPF loader envelope.
pub const PQ_BPF_MAGIC: [u8; 8] = *b"EBPF74PQ";

/// Fixed header byte size (`magic[8] + level[1] + reserved[3] + epoch[4] + prog_len[4] + digest[32]`).
pub const PQ_BPF_HEADER_LEN: usize = 52;

/// FIPS 204 ML-DSA-44 public key length in bytes.
pub const MLDSA44_PK_LEN: usize = 1312;
/// FIPS 204 ML-DSA-44 signature length in bytes.
pub const MLDSA44_SIG_LEN: usize = 2420;
/// FIPS 204 ML-DSA-65 public key length in bytes.
pub const MLDSA65_PK_LEN: usize = 1952;
/// FIPS 204 ML-DSA-65 signature length in bytes.
pub const MLDSA65_SIG_LEN: usize = 3309;
/// FIPS 204 ML-DSA-87 public key length in bytes.
pub const MLDSA87_PK_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 signature length in bytes.
pub const MLDSA87_SIG_LEN: usize = 4627;

/// Supported FIPS 204 ML-DSA parameter sets for eBPF program signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaLevel {
    /// ML-DSA-44 (NIST Category 2).
    MlDsa44,
    /// ML-DSA-65 (NIST Category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST Category 5).
    MlDsa87,
}

impl MlDsaLevel {
    /// Expected public key byte length for this parameter set.
    #[must_use]
    pub const fn pubkey_len(self) -> usize {
        match self {
            Self::MlDsa44 => MLDSA44_PK_LEN,
            Self::MlDsa65 => MLDSA65_PK_LEN,
            Self::MlDsa87 => MLDSA87_PK_LEN,
        }
    }

    /// Expected detached signature byte length for this parameter set.
    #[must_use]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa44 => MLDSA44_SIG_LEN,
            Self::MlDsa65 => MLDSA65_SIG_LEN,
            Self::MlDsa87 => MLDSA87_SIG_LEN,
        }
    }
}

/// Parsed metadata header for a PQ-signed eBPF loader envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqBpfEnvelopeHeader {
    /// Envelope magic (must equal [`PQ_BPF_MAGIC`]).
    pub magic: [u8; 8],
    /// Selected FIPS 204 ML-DSA parameter set.
    pub level: MlDsaLevel,
    /// Monotonic security epoch for anti-rollback enforcement.
    pub security_epoch: u32,
    /// Program bytecode length in bytes (`> 0`, multiple of 8).
    pub prog_len: usize,
    /// SHA-256 digest binding the signed program payload.
    pub prog_sha256: [u8; 32],
}

/// Validate envelope magic, non-zero digest, anti-rollback epoch, exact total
/// length (`header + prog + pubkey + sig`), and BPF 8-byte program alignment.
pub const fn validate_pq_envelope(
    header: PqBpfEnvelopeHeader,
    total_envelope_bytes: usize,
    min_security_epoch: u32,
) -> Result<usize, VerifyError> {
    let mut i = 0;
    while i < 8 {
        if header.magic[i] != PQ_BPF_MAGIC[i] {
            return Err(VerifyError::PqHeaderInvalid);
        }
        i += 1;
    }
    if header.prog_len == 0 || !header.prog_len.is_multiple_of(8) {
        return Err(VerifyError::PqHeaderInvalid);
    }
    if header.security_epoch < min_security_epoch {
        return Err(VerifyError::PqEpochRollback);
    }
    let mut or_acc = 0u8;
    let mut j = 0;
    while j < 32 {
        or_acc |= header.prog_sha256[j];
        j += 1;
    }
    if or_acc == 0 {
        return Err(VerifyError::PqZeroDigest);
    }
    let Some(with_prog) = PQ_BPF_HEADER_LEN.checked_add(header.prog_len) else {
        return Err(VerifyError::PqLengthMismatch);
    };
    let Some(with_pk) = with_prog.checked_add(header.level.pubkey_len()) else {
        return Err(VerifyError::PqLengthMismatch);
    };
    let Some(expected_total) = with_pk.checked_add(header.level.sig_len()) else {
        return Err(VerifyError::PqLengthMismatch);
    };
    if total_envelope_bytes != expected_total {
        return Err(VerifyError::PqLengthMismatch);
    }
    Ok(expected_total)
}
