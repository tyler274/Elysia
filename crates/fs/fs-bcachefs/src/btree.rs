//! Clean-room CRC32C-verified btree node container with depth/ordering invariants.

use alloc::vec;
use alloc::vec::Vec;

use crate::bkey::{BchBkey, Bpos};
use crate::checksum::{BchCsum, is_all_ones, is_all_zeros};
use crate::error::{BchError, Result};
use crate::sb::BCH_BLKSIZE;

/// Standard bcachefs btree node magic (`0x90135c78b99e07f5`).
pub const BCH_BSET_MAGIC: u64 = 0x9013_5c78_b99e_07f5;
/// Fixed header size of a clean-room btree node block.
pub const BSET_HDR_SIZE: usize = 80;
/// Maximum allowed btree depth defending against cyclic/malicious trees.
pub const MAX_BTREE_LEVELS: u8 = 8;

/// Bcachefs btree identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BtreeId {
    /// File data extents.
    Extents = 0,
    /// Inode records.
    Inodes = 1,
    /// Directory entries.
    Dirents = 2,
    /// Extended attributes.
    Xattrs = 3,
    /// Bucket allocation metadata.
    Alloc = 4,
}

/// Decoded and CRC32C-verified clean-room btree node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtreeNode {
    /// Owning btree ID.
    pub btree_id: u8,
    /// Tree level (`0` = leaf).
    pub level: u8,
    /// Node sequence number.
    pub seq: u64,
    /// Minimum inclusive key bound.
    pub min_key: Bpos,
    /// Maximum inclusive key bound.
    pub max_key: Bpos,
    /// Sorted list of keys (strictly increasing by `p`).
    pub keys: Vec<BchBkey>,
}

impl BtreeNode {
    /// Creates an empty leaf node for `btree_id`.
    #[must_use]
    pub fn new_leaf(btree_id: u8, seq: u64) -> Self {
        Self {
            btree_id,
            level: 0,
            seq,
            min_key: Bpos::MIN,
            max_key: Bpos::MAX,
            keys: Vec::new(),
        }
    }

    /// Inserts or replaces a key, keeping `keys` strictly sorted by `Bpos`.
    pub fn upsert(&mut self, key: BchBkey) -> Result<()> {
        if key.p < self.min_key || key.p > self.max_key {
            return Err(BchError::InvalidBtree);
        }
        match self.keys.binary_search_by_key(&key.p, |k| k.p) {
            Ok(idx) => self.keys[idx] = key,
            Err(idx) => self.keys.insert(idx, key),
        }
        Ok(())
    }

    /// Looks up a key by exact position.
    #[must_use]
    pub fn get(&self, pos: Bpos) -> Option<&BchBkey> {
        let idx = self.keys.binary_search_by_key(&pos, |k| k.p).ok()?;
        self.keys.get(idx)
    }

    /// Removes the key at `pos`, returning it if present.
    pub fn remove(&mut self, pos: Bpos) -> Option<BchBkey> {
        let idx = self.keys.binary_search_by_key(&pos, |k| k.p).ok()?;
        Some(self.keys.remove(idx))
    }

    /// Serializes this node into a CRC32C-authenticated 4 KiB-aligned buffer.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.level >= MAX_BTREE_LEVELS {
            return Err(BchError::NodeCycle);
        }
        let mut body = Vec::new();
        for key in &self.keys {
            key.encode_into(&mut body)?;
        }
        let total = BSET_HDR_SIZE
            .checked_add(body.len())
            .ok_or(BchError::BoundsOverflow)?;
        let padded = total.div_ceil(BCH_BLKSIZE) * BCH_BLKSIZE;
        let mut out = vec![0u8; padded];
        out[16..24].copy_from_slice(&BCH_BSET_MAGIC.to_le_bytes());
        out[24] = self.btree_id;
        out[25] = self.level;
        out[28..32].copy_from_slice(&(body.len() as u32).to_le_bytes());
        out[32..40].copy_from_slice(&self.seq.to_le_bytes());
        out[40..60].copy_from_slice(&self.min_key.encode());
        out[60..80].copy_from_slice(&self.max_key.encode());
        out[BSET_HDR_SIZE..total].copy_from_slice(&body);
        let csum = BchCsum::from_crc32c(&out[16..total]);
        out[0..16].copy_from_slice(&csum.encode());
        Ok(out)
    }

    /// Decodes and verifies a btree node from `src`.
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < BSET_HDR_SIZE {
            return Err(BchError::BufferTooShort);
        }
        if is_all_ones(&src[..BSET_HDR_SIZE]) || is_all_zeros(&src[..BSET_HDR_SIZE]) {
            return Err(BchError::PoisonedRead);
        }
        let magic = u64::from_le_bytes([
            src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
        ]);
        if magic != BCH_BSET_MAGIC {
            return Err(BchError::InvalidBtree);
        }
        let btree_id = src[24];
        let level = src[25];
        if level >= MAX_BTREE_LEVELS {
            return Err(BchError::NodeCycle);
        }
        let body_len = u32::from_le_bytes([src[28], src[29], src[30], src[31]]) as usize;
        let total = BSET_HDR_SIZE
            .checked_add(body_len)
            .ok_or(BchError::BoundsOverflow)?;
        if total > src.len() {
            return Err(BchError::InvalidBtree);
        }
        let mut csum_bytes = [0u8; 16];
        csum_bytes.copy_from_slice(&src[0..16]);
        let csum = BchCsum::decode(&csum_bytes);
        if !csum.matches_crc32c(&src[16..total]) {
            return Err(BchError::ChecksumMismatch);
        }
        let seq = u64::from_le_bytes([
            src[32], src[33], src[34], src[35], src[36], src[37], src[38], src[39],
        ]);
        let min_key = Bpos::decode(&src[40..60])?;
        let max_key = Bpos::decode(&src[60..80])?;
        if min_key > max_key {
            return Err(BchError::InvalidBtree);
        }

        let mut keys = Vec::new();
        let mut pos = BSET_HDR_SIZE;
        let mut prev_pos: Option<Bpos> = None;
        while pos < total {
            let (key, consumed) = BchBkey::decode(&src[pos..total])?;
            if key.p < min_key || key.p > max_key {
                return Err(BchError::InvalidBtree);
            }
            if let Some(prev) = prev_pos
                && key.p <= prev
            {
                return Err(BchError::InvalidBtree);
            }
            prev_pos = Some(key.p);
            keys.push(key);
            pos += consumed;
        }
        Ok(Self {
            btree_id,
            level,
            seq,
            min_key,
            max_key,
            keys,
        })
    }
}
