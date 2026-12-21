//! Pure-safe key derivation (`HMAC-SHA256`, `HMAC-SHA512`, `PBKDF2-HMAC-SHA256`,
//! `PBKDF2-HMAC-SHA512`), `Argon2id` parameter validation, and constant-time
//! AES hardware acceleration capability selection for Elysia `dm-crypt`/LUKS2.

use crate::crypto::{Sha256, Sha512, zeroize_bytes};

/// Minimum salt length recommended for LUKS2 keyslot KDFs (bytes).
pub const MIN_KDF_SALT_LEN: usize = 8;
/// Default safety ceiling for `Argon2id` memory cost in KiB (1 GiB).
pub const MAX_ARGON2_MEMORY_KIB: u32 = 1024 * 1024;
/// Maximum `Argon2id` parallelism lanes accepted in policy checks.
pub const MAX_ARGON2_PARALLELISM: u32 = 64;
/// Maximum `PBKDF2` iteration count allowed per bounded call.
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Validation error for KDF and acceleration selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfError {
    /// Zero iterations or invalid lane/memory parameter.
    InvalidParams,
    /// Salt shorter than [`MIN_KDF_SALT_LEN`] or empty output buffer.
    InvalidLength,
    /// Configured cost exceeds the bounded policy limit.
    CostExceeded,
    /// Arithmetic overflow computing block count or memory budget.
    Overflow,
}

/// Computes `HMAC-SHA256(key, msg1 || msg2)` (RFC 2104) without allocation,
/// zeroizing all padded key blocks.
#[must_use]
pub fn hmac_sha256_two(key: &[u8], msg1: &[u8], msg2: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_pad = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha256::new();
        h.update(key);
        let d = h.finalize();
        k_pad[..32].copy_from_slice(&d);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; BLOCK];
    let mut opad = [0u8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg1);
    inner.update(msg2);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();

    zeroize_bytes(&mut k_pad);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    out
}

/// Computes `HMAC-SHA256(key, msg)` (RFC 2104), zeroizing the padded key block.
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_two(key, msg, &[])
}

/// Computes `HMAC-SHA512(key, msg1 || msg2)` (RFC 2104) without allocation,
/// zeroizing all padded key blocks.
#[must_use]
pub fn hmac_sha512_two(key: &[u8], msg1: &[u8], msg2: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k_pad = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha512::new();
        h.update(key);
        let d = h.finalize();
        k_pad[..64].copy_from_slice(&d);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; BLOCK];
    let mut opad = [0u8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }

    let mut inner = Sha512::new();
    inner.update(&ipad);
    inner.update(msg1);
    inner.update(msg2);
    let inner_hash = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();

    zeroize_bytes(&mut k_pad);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    out
}

/// Computes `HMAC-SHA512(key, msg)` (RFC 2104), zeroizing the padded key block.
#[must_use]
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    hmac_sha512_two(key, msg, &[])
}

/// Computes `PBKDF2-HMAC-SHA256(password, salt, iterations, out)` (RFC 2898 /
/// RFC 7914) without allocation, zeroizing intermediate HMAC blocks.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), KdfError> {
    if iterations == 0 {
        return Err(KdfError::InvalidParams);
    }
    if iterations > MAX_PBKDF2_ITERATIONS {
        return Err(KdfError::CostExceeded);
    }
    if out.is_empty() {
        return Err(KdfError::InvalidLength);
    }

    let mut block_idx: u32 = 1;
    let mut offset = 0usize;
    while offset < out.len() {
        let idx_be = block_idx.to_be_bytes();
        let mut u = hmac_sha256_two(password, salt, &idx_be);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for (dst, &src) in t.iter_mut().zip(u.iter()) {
                *dst ^= src;
            }
        }
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        zeroize_bytes(&mut u);
        zeroize_bytes(&mut t);
        offset += take;
        block_idx = block_idx.checked_add(1).ok_or(KdfError::Overflow)?;
    }
    Ok(())
}

/// Computes `PBKDF2-HMAC-SHA512(password, salt, iterations, out)` (RFC 2898 /
/// RFC 7914) without allocation, zeroizing intermediate HMAC blocks.
pub fn pbkdf2_hmac_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), KdfError> {
    if iterations == 0 {
        return Err(KdfError::InvalidParams);
    }
    if iterations > MAX_PBKDF2_ITERATIONS {
        return Err(KdfError::CostExceeded);
    }
    if out.is_empty() {
        return Err(KdfError::InvalidLength);
    }

    let mut block_idx: u32 = 1;
    let mut offset = 0usize;
    while offset < out.len() {
        let idx_be = block_idx.to_be_bytes();
        let mut u = hmac_sha512_two(password, salt, &idx_be);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha512(password, &u);
            for (dst, &src) in t.iter_mut().zip(u.iter()) {
                *dst ^= src;
            }
        }
        let take = (out.len() - offset).min(64);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        zeroize_bytes(&mut u);
        zeroize_bytes(&mut t);
        offset += take;
        block_idx = block_idx.checked_add(1).ok_or(KdfError::Overflow)?;
    }
    Ok(())
}

/// Validated LUKS2 `argon2id` keyslot KDF parameters (RFC 9106).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Time cost (passes over memory, `>= 1`).
    pub time_cost: u32,
    /// Memory cost in KiB (`>= 8 * parallelism`, `<= MAX_ARGON2_MEMORY_KIB`).
    pub memory_kib: u32,
    /// Parallelism lanes (`1..=MAX_ARGON2_PARALLELISM`).
    pub parallelism: u32,
    /// Salt byte length (`>= MIN_KDF_SALT_LEN`).
    pub salt_len: usize,
    /// Output derived-key length (`>= 16`).
    pub out_len: usize,
}

impl Argon2idParams {
    /// Validates `argon2id` parameters against RFC 9106 and bounded memory
    /// limits, returning the rounded total 1 KiB block count (`memory_blocks`).
    pub const fn validate(self) -> Result<u32, KdfError> {
        if self.time_cost == 0 || self.parallelism == 0 || self.parallelism > MAX_ARGON2_PARALLELISM
        {
            return Err(KdfError::InvalidParams);
        }
        if self.salt_len < MIN_KDF_SALT_LEN || self.out_len < 16 {
            return Err(KdfError::InvalidLength);
        }
        let Some(min_mem) = 8u32.checked_mul(self.parallelism) else {
            return Err(KdfError::Overflow);
        };
        if self.memory_kib < min_mem {
            return Err(KdfError::InvalidParams);
        }
        if self.memory_kib > MAX_ARGON2_MEMORY_KIB {
            return Err(KdfError::CostExceeded);
        }
        // RFC 9106 rounds memory_blocks down to a multiple of `4 * parallelism`.
        let Some(sync_step) = 4u32.checked_mul(self.parallelism) else {
            return Err(KdfError::Overflow);
        };
        let aligned = (self.memory_kib / sync_step) * sync_step;
        if aligned < min_mem {
            return Err(KdfError::InvalidParams);
        }
        Ok(aligned)
    }
}

/// CPU hardware acceleration features governing constant-time `AES-XTS` dispatch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AesHwCaps {
    /// `CPUID.01H:ECX.AES[bit 25]`.
    pub aes_ni: bool,
    /// `CPUID.01H:ECX.PCLMULQDQ[bit 1]`.
    pub pclmulqdq: bool,
    /// `CPUID.07H.0:ECX.VAES[bit 9]` (AVX2/AVX-512 vector AES).
    pub vaes: bool,
    /// `CPUID.07H.0:ECX.VPCLMULQDQ[bit 10]` (vector carry-less multiply).
    pub vpclmulqdq: bool,
    /// `AVX2` or `AVX-512F` available for wide lanes.
    pub avx2: bool,
}

/// Selected `AES-XTS` execution backend.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AesAccelBackend {
    /// Pure-safe FIPS-197 fallback (always available, `#![forbid(unsafe_code)]`).
    SoftwareSbox = 0,
    /// Constant-time `AES-NI` + `PCLMULQDQ` scalar hardware path.
    AesNiPclmul = 1,
    /// Constant-time `VAES` + `VPCLMULQDQ` multi-block hardware path (Zen 4/5).
    VaesVpclmul = 2,
}

/// Selects the strongest constant-time `AES-XTS` backend strictly supported by
/// `caps` (fails closed to [`AesAccelBackend::SoftwareSbox`] if prerequisites
/// are incomplete).
#[must_use]
pub const fn select_aes_backend(caps: AesHwCaps) -> AesAccelBackend {
    if caps.aes_ni && caps.pclmulqdq && caps.vaes && caps.vpclmulqdq && caps.avx2 {
        AesAccelBackend::VaesVpclmul
    } else if caps.aes_ni && caps.pclmulqdq {
        AesAccelBackend::AesNiPclmul
    } else {
        AesAccelBackend::SoftwareSbox
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_tc2() {
        // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?").
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(mac, expected);
    }

    #[test]
    fn rfc4231_hmac_sha512_tc2() {
        let mac = hmac_sha512(b"Jefe", b"what do ya want for nothing?");
        let expected_prefix: [u8; 8] = [0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2];
        assert_eq!(&mac[..8], &expected_prefix);
        let expected_suffix: [u8; 8] = [0x63, 0x6e, 0x07, 0x0a, 0x38, 0xbc, 0xe7, 0x37];
        assert_eq!(&mac[56..], &expected_suffix);
    }

    #[test]
    fn rfc6070_pbkdf2_hmac_sha256_kat() {
        // RFC 7914 §11 / standard PBKDF2-HMAC-SHA256 ("password", "salt", c=1, dkLen=32).
        let mut dk = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk).unwrap();
        let expected: [u8; 32] = [
            0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
            0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
            0xb7, 0x0b, 0xe1, 0x7b,
        ];
        assert_eq!(dk, expected);

        let mut dk2 = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk2).unwrap();
        let expected2: [u8; 8] = [0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3];
        assert_eq!(&dk2[..8], &expected2);
        assert_eq!(
            pbkdf2_hmac_sha256(b"p", b"s", 0, &mut dk2),
            Err(KdfError::InvalidParams)
        );
    }

    #[test]
    fn pbkdf2_hmac_sha512_rejects_empty_and_runs_multi_block() {
        let mut dk = [0u8; 80];
        pbkdf2_hmac_sha512(b"password", b"salt1234", 2, &mut dk).unwrap();
        assert!(dk.iter().any(|&b| b != 0));
        assert_eq!(
            pbkdf2_hmac_sha512(b"p", b"s", 1, &mut []),
            Err(KdfError::InvalidLength)
        );
    }

    #[test]
    fn argon2id_params_and_aes_backend_selection() {
        let ok = Argon2idParams {
            time_cost: 4,
            memory_kib: 65_536,
            parallelism: 4,
            salt_len: 32,
            out_len: 64,
        };
        assert_eq!(ok.validate(), Ok(65_536));

        let too_low = Argon2idParams {
            memory_kib: 16,
            ..ok
        };
        assert_eq!(too_low.validate(), Err(KdfError::InvalidParams));

        let too_high = Argon2idParams {
            memory_kib: MAX_ARGON2_MEMORY_KIB + 1,
            ..ok
        };
        assert_eq!(too_high.validate(), Err(KdfError::CostExceeded));

        assert_eq!(
            select_aes_backend(AesHwCaps::default()),
            AesAccelBackend::SoftwareSbox
        );
        assert_eq!(
            select_aes_backend(AesHwCaps {
                aes_ni: true,
                pclmulqdq: false,
                ..AesHwCaps::default()
            }),
            AesAccelBackend::SoftwareSbox
        );
        assert_eq!(
            select_aes_backend(AesHwCaps {
                aes_ni: true,
                pclmulqdq: true,
                ..AesHwCaps::default()
            }),
            AesAccelBackend::AesNiPclmul
        );
        assert_eq!(
            select_aes_backend(AesHwCaps {
                aes_ni: true,
                pclmulqdq: true,
                vaes: true,
                vpclmulqdq: true,
                avx2: true,
            }),
            AesAccelBackend::VaesVpclmul
        );
    }
}
