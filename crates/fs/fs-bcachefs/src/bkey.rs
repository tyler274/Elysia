//! Clean-room bcachefs `bpos` key ordering and `bkey` framing.

use alloc::vec::Vec;

use crate::error::{BchError, Result};

/// Logical btree key position ordered by `(inode, offset, snapshot)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bpos {
    /// Owning inode number (`u64::MAX` for `SPOS_MAX`).
    pub inode: u64,
    /// Offset within object (bytes/sectors or hash).
    pub offset: u64,
    /// Snapshot ID (`0` for default volume).
    pub snapshot: u32,
}

impl Bpos {
    /// Minimum possible key position.
    pub const MIN: Self = Self {
        inode: 0,
        offset: 0,
        snapshot: 0,
    };
    /// Maximum possible key position (`SPOS_MAX`).
    pub const MAX: Self = Self {
        inode: u64::MAX,
        offset: u64::MAX,
        snapshot: u32::MAX,
    };

    /// Encodes into 20 little-endian bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; 20] {
        let i = self.inode.to_le_bytes();
        let o = self.offset.to_le_bytes();
        let s = self.snapshot.to_le_bytes();
        [
            i[0], i[1], i[2], i[3], i[4], i[5], i[6], i[7], o[0], o[1], o[2], o[3], o[4], o[5],
            o[6], o[7], s[0], s[1], s[2], s[3],
        ]
    }

    /// Decodes from 20 little-endian bytes.
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < 20 {
            return Err(BchError::BufferTooShort);
        }
        Ok(Self {
            inode: u64::from_le_bytes([
                src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
            ]),
            offset: u64::from_le_bytes([
                src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
            ]),
            snapshot: u32::from_le_bytes([src[16], src[17], src[18], src[19]]),
        })
    }
}

/// Bcachefs key value type codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BchKeyType {
    /// Deleted placeholder.
    Deleted = 0,
    /// Directory hash whiteout.
    HashWhiteout = 4,
    /// Extent mapping.
    Extent = 6,
    /// Inode record (v3).
    InodeV3 = 28,
    /// Directory entry record.
    Dirent = 10,
    /// Extended attribute record.
    Xattr = 11,
    /// Allocation bucket record (v4).
    AllocV4 = 26,
    /// Inline file data.
    InlineData = 17,
}

/// Maximum payload bytes allowed in a single clean-room encoded `BchBkey`.
pub const MAX_BKEY_PAYLOAD_BYTES: usize = 2048;
/// Fixed header size of a clean-room serialized `BchBkey`.
pub const BKEY_HDR_SIZE: usize = 36;

/// Clean-room unpacked btree key (`bkey_i`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BchBkey {
    /// Logical key position.
    pub p: Bpos,
    /// Key value type (`BchKeyType` raw discriminant).
    pub key_type: u8,
    /// Extent/entry size in logical units.
    pub size: u32,
    /// Monotonic key version.
    pub version: u64,
    /// Value payload bytes.
    pub payload: Vec<u8>,
}

impl BchBkey {
    /// Constructs a new `BchBkey` validating payload bounds.
    pub fn new(p: Bpos, key_type: u8, size: u32, version: u64, payload: Vec<u8>) -> Result<Self> {
        if payload.len() > MAX_BKEY_PAYLOAD_BYTES {
            return Err(BchError::InvalidKey);
        }
        Ok(Self {
            p,
            key_type,
            size,
            version,
            payload,
        })
    }

    /// Returns the total encoded byte length of this key.
    #[must_use]
    pub fn encoded_len(&self) -> Option<usize> {
        BKEY_HDR_SIZE.checked_add(self.payload.len())
    }

    /// Encodes this key into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.payload.len() > MAX_BKEY_PAYLOAD_BYTES {
            return Err(BchError::InvalidKey);
        }
        out.extend_from_slice(&self.p.encode());
        out.push(self.key_type);
        out.push(0);
        out.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    /// Decodes one `BchBkey` from the front of `src`, returning `(key, bytes_consumed)`.
    pub fn decode(src: &[u8]) -> Result<(Self, usize)> {
        if src.len() < BKEY_HDR_SIZE {
            return Err(BchError::BufferTooShort);
        }
        let p = Bpos::decode(&src[0..20])?;
        let key_type = src[20];
        let payload_len = u16::from_le_bytes([src[22], src[23]]) as usize;
        if payload_len > MAX_BKEY_PAYLOAD_BYTES {
            return Err(BchError::InvalidKey);
        }
        let size = u32::from_le_bytes([src[24], src[25], src[26], src[27]]);
        let version = u64::from_le_bytes([
            src[28], src[29], src[30], src[31], src[32], src[33], src[34], src[35],
        ]);
        let end = BKEY_HDR_SIZE
            .checked_add(payload_len)
            .ok_or(BchError::BoundsOverflow)?;
        if end > src.len() {
            return Err(BchError::BufferTooShort);
        }
        Ok((
            Self {
                p,
                key_type,
                size,
                version,
                payload: src[BKEY_HDR_SIZE..end].to_vec(),
            },
            end,
        ))
    }
}
