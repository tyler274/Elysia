//! ZFS and storage crypto/compression offload descriptors (`BLAKE3`, `AES-256-GCM`,
//! `LZ4`) using handle-only key slots (never raw key material in descriptors).

use crate::common::{
    AccelError, DESCRIPTOR_BYTES, MAX_OFFLOAD_BYTES, get_u32_le, get_u64_le, put_u32_le,
    put_u64_le, validate_dma_span,
};

/// Wire magic identifying a ZFS/crypto offload descriptor (`"ZFC1"`).
pub const ZFS_CRYPTO_DESC_MAGIC: u32 = 0x5A46_4331;
/// Descriptor format version.
pub const ZFS_CRYPTO_DESC_VERSION: u8 = 1;
/// Maximum number of hardware key-vault slots (handle-only reference).
pub const MAX_KEY_SLOTS: u8 = 64;
/// AES-256-GCM authentication tag size (bytes).
pub const AES_GCM_TAG_BYTES: u32 = 16;
/// BLAKE3 output digest size (bytes).
pub const BLAKE3_DIGEST_BYTES: u32 = 32;

/// ZFS/storage acceleration operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CryptoOp {
    /// BLAKE3 256-bit cryptographic hash.
    Blake3Hash = 1,
    /// AES-256-GCM authenticated encryption (appends 16-byte tag).
    Aes256GcmEncrypt = 2,
    /// AES-256-GCM authenticated decryption (verifies & strips 16-byte tag).
    Aes256GcmDecrypt = 3,
    /// LZ4 block compression.
    Lz4Compress = 4,
    /// LZ4 block decompression.
    Lz4Decompress = 5,
}

/// Validated 64-byte LE ZFS/crypto offload descriptor.
///
/// Raw encryption keys are strictly excluded from descriptors; AEAD operations
/// reference a sealed hardware slot index (`0..MAX_KEY_SLOTS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsCryptoDesc {
    /// Operation code.
    pub op: CryptoOp,
    /// Sealed hardware key slot index (must be `0` for non-keyed ops, `< 64` for AEAD).
    pub key_slot: u8,
    /// Source DMA address (64-byte aligned).
    pub src_addr: u64,
    /// Source payload length (bytes).
    pub src_len: u32,
    /// Destination DMA address (64-byte aligned).
    pub dst_addr: u64,
    /// Destination buffer capacity (bytes).
    pub dst_len: u32,
    /// Optional 96-bit AES-GCM IV truncated to caller nonce epoch / counter.
    pub iv_counter: u64,
    /// Monotonic submission sequence identifier.
    pub seq_id: u32,
}

impl ZfsCryptoDesc {
    /// Validates key-slot bounds, DMA alignment, and minimum output capacity.
    pub const fn validate(&self) -> Result<(), AccelError> {
        if let Err(e) = validate_dma_span(self.src_addr, self.src_len, MAX_OFFLOAD_BYTES) {
            return Err(e);
        }
        if let Err(e) = validate_dma_span(self.dst_addr, self.dst_len, MAX_OFFLOAD_BYTES) {
            return Err(e);
        }
        match self.op {
            CryptoOp::Blake3Hash => {
                if self.key_slot != 0 {
                    return Err(AccelError::UnsupportedCipher);
                }
                if self.dst_len < BLAKE3_DIGEST_BYTES {
                    return Err(AccelError::LengthExceeded);
                }
            }
            CryptoOp::Aes256GcmEncrypt => {
                if self.key_slot >= MAX_KEY_SLOTS {
                    return Err(AccelError::UnsupportedCipher);
                }
                let needed = match self.src_len.checked_add(AES_GCM_TAG_BYTES) {
                    Some(v) => v,
                    None => return Err(AccelError::SizeOverflow),
                };
                if self.dst_len < needed {
                    return Err(AccelError::LengthExceeded);
                }
            }
            CryptoOp::Aes256GcmDecrypt => {
                if self.key_slot >= MAX_KEY_SLOTS {
                    return Err(AccelError::UnsupportedCipher);
                }
                if self.src_len < AES_GCM_TAG_BYTES {
                    return Err(AccelError::InvalidRegion);
                }
                let needed = self.src_len - AES_GCM_TAG_BYTES;
                if needed > 0 && self.dst_len < needed {
                    return Err(AccelError::LengthExceeded);
                }
            }
            CryptoOp::Lz4Compress | CryptoOp::Lz4Decompress => {
                if self.key_slot != 0 {
                    return Err(AccelError::UnsupportedCipher);
                }
            }
        }
        Ok(())
    }

    /// Encodes a validated ZFS/crypto descriptor into 64-byte LE format.
    pub fn encode_le(&self) -> Result<[u8; DESCRIPTOR_BYTES], AccelError> {
        self.validate()?;
        let mut out = [0u8; DESCRIPTOR_BYTES];
        put_u32_le(&mut out, 0, ZFS_CRYPTO_DESC_MAGIC);
        out[4] = ZFS_CRYPTO_DESC_VERSION;
        out[5] = self.op as u8;
        out[6] = self.key_slot;
        put_u32_le(&mut out, 12, self.seq_id);
        put_u64_le(&mut out, 16, self.src_addr);
        put_u32_le(&mut out, 24, self.src_len);
        put_u32_le(&mut out, 28, self.dst_len);
        put_u64_le(&mut out, 32, self.dst_addr);
        put_u64_le(&mut out, 40, self.iv_counter);
        Ok(out)
    }

    /// Decodes and validates a 64-byte LE ZFS/crypto descriptor.
    pub fn decode_le(raw: &[u8; DESCRIPTOR_BYTES]) -> Result<Self, AccelError> {
        if get_u32_le(raw, 0) != ZFS_CRYPTO_DESC_MAGIC || raw[4] != ZFS_CRYPTO_DESC_VERSION {
            return Err(AccelError::InvalidDescriptor);
        }
        if raw[7..12].iter().any(|&b| b != 0) || raw[48..64].iter().any(|&b| b != 0) {
            return Err(AccelError::InvalidDescriptor);
        }
        let op = match raw[5] {
            1 => CryptoOp::Blake3Hash,
            2 => CryptoOp::Aes256GcmEncrypt,
            3 => CryptoOp::Aes256GcmDecrypt,
            4 => CryptoOp::Lz4Compress,
            5 => CryptoOp::Lz4Decompress,
            _ => return Err(AccelError::UnsupportedCipher),
        };
        let desc = Self {
            op,
            key_slot: raw[6],
            seq_id: get_u32_le(raw, 12),
            src_addr: get_u64_le(raw, 16),
            src_len: get_u32_le(raw, 24),
            dst_len: get_u32_le(raw, 28),
            dst_addr: get_u64_le(raw, 32),
            iv_counter: get_u64_le(raw, 40),
        };
        desc.validate()?;
        Ok(desc)
    }
}
