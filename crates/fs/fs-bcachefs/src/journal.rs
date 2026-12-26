//! Clean-room CRC32C-verified journal (`jset`) framing and monotonic replay.

use alloc::vec;
use alloc::vec::Vec;

use crate::bkey::BchBkey;
use crate::checksum::{BchCsum, is_all_ones, is_all_zeros};
use crate::error::{BchError, Result};
use crate::sb::BCH_BLKSIZE;

/// Standard bcachefs journal entry set magic (`0x245235c1a3625032`).
pub const BCH_JSET_MAGIC: u64 = 0x2452_35c1_a362_5032;
/// Fixed byte size of the journal entry header (including 16-byte `bch_csum`).
pub const JSET_HDR_SIZE: usize = 56;
/// Maximum journal entries replayed during mount (DoS / cycle bound).
pub const MAX_JOURNAL_REPLAY_ENTRIES: usize = 8192;

/// One journaled btree mutation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsetRecord {
    /// Target btree identifier.
    pub btree_id: u8,
    /// `0` = insert/overwrite key, `1` = delete key.
    pub is_delete: bool,
    /// Key payload.
    pub key: BchBkey,
}

/// Decoded and CRC32C-verified journal entry set (`jset`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsetEntry {
    /// Strictly increasing journal sequence number.
    pub seq: u64,
    /// Oldest un-reclaimed sequence number referenced by this entry.
    pub last_seq: u64,
    /// Entry format version.
    pub version: u32,
    /// Entry flags.
    pub flags: u32,
    /// Mutation records carried by this entry.
    pub records: Vec<JsetRecord>,
}

impl JsetEntry {
    /// Encodes this journal entry into a CRC32C-authenticated 4 KiB-aligned buffer.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        for rec in &self.records {
            body.push(rec.btree_id);
            body.push(u8::from(rec.is_delete));
            body.extend_from_slice(&[0u8; 2]);
            rec.key.encode_into(&mut body)?;
        }
        let total = JSET_HDR_SIZE
            .checked_add(body.len())
            .ok_or(BchError::BoundsOverflow)?;
        let padded = total.div_ceil(BCH_BLKSIZE) * BCH_BLKSIZE;
        let mut out = vec![0u8; padded];
        out[16..24].copy_from_slice(&BCH_JSET_MAGIC.to_le_bytes());
        out[24..32].copy_from_slice(&self.seq.to_le_bytes());
        out[32..40].copy_from_slice(&self.last_seq.to_le_bytes());
        out[40..44].copy_from_slice(&self.version.to_le_bytes());
        out[44..48].copy_from_slice(&self.flags.to_le_bytes());
        out[48..52].copy_from_slice(&(body.len() as u32).to_le_bytes());
        out[52..56].copy_from_slice(&(self.records.len() as u32).to_le_bytes());
        out[JSET_HDR_SIZE..total].copy_from_slice(&body);
        let csum = BchCsum::from_crc32c(&out[16..total]);
        out[0..16].copy_from_slice(&csum.encode());
        Ok(out)
    }

    /// Decodes and verifies a journal entry from `src`.
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < JSET_HDR_SIZE {
            return Err(BchError::BufferTooShort);
        }
        if is_all_ones(&src[..JSET_HDR_SIZE]) || is_all_zeros(&src[..JSET_HDR_SIZE]) {
            return Err(BchError::PoisonedRead);
        }
        let magic = u64::from_le_bytes([
            src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
        ]);
        if magic != BCH_JSET_MAGIC {
            return Err(BchError::InvalidJournal);
        }
        let body_len = u32::from_le_bytes([src[48], src[49], src[50], src[51]]) as usize;
        let rec_count = u32::from_le_bytes([src[52], src[53], src[54], src[55]]) as usize;
        if rec_count > MAX_JOURNAL_REPLAY_ENTRIES {
            return Err(BchError::InvalidJournal);
        }
        let total = JSET_HDR_SIZE
            .checked_add(body_len)
            .ok_or(BchError::BoundsOverflow)?;
        if total > src.len() {
            return Err(BchError::InvalidJournal);
        }
        let mut csum_bytes = [0u8; 16];
        csum_bytes.copy_from_slice(&src[0..16]);
        let csum = BchCsum::decode(&csum_bytes);
        if !csum.matches_crc32c(&src[16..total]) {
            return Err(BchError::ChecksumMismatch);
        }
        let seq = u64::from_le_bytes([
            src[24], src[25], src[26], src[27], src[28], src[29], src[30], src[31],
        ]);
        let last_seq = u64::from_le_bytes([
            src[32], src[33], src[34], src[35], src[36], src[37], src[38], src[39],
        ]);
        if last_seq > seq {
            return Err(BchError::InvalidJournal);
        }
        let version = u32::from_le_bytes([src[40], src[41], src[42], src[43]]);
        let flags = u32::from_le_bytes([src[44], src[45], src[46], src[47]]);

        let mut records = Vec::with_capacity(rec_count);
        let mut pos = JSET_HDR_SIZE;
        for _ in 0..rec_count {
            if pos + 4 > total {
                return Err(BchError::InvalidJournal);
            }
            let btree_id = src[pos];
            let is_delete = src[pos + 1] != 0;
            pos += 4;
            let (key, consumed) = BchBkey::decode(&src[pos..total])?;
            pos += consumed;
            records.push(JsetRecord {
                btree_id,
                is_delete,
                key,
            });
        }
        if pos != total {
            return Err(BchError::InvalidJournal);
        }
        Ok(Self {
            seq,
            last_seq,
            version,
            flags,
            records,
        })
    }
}

/// Validates strictly increasing journal sequence numbers and counts entries
/// strictly newer than `clean_seq`, rejecting cycles/excessive replay length.
pub fn validate_replay_seqs(clean_seq: u64, seqs: &[u64]) -> Result<usize> {
    if seqs.len() > MAX_JOURNAL_REPLAY_ENTRIES {
        return Err(BchError::NodeCycle);
    }
    let mut prev_seq: Option<u64> = None;
    let mut newer = 0usize;
    for &seq in seqs {
        if let Some(prev) = prev_seq
            && seq <= prev
        {
            return Err(BchError::InvalidJournal);
        }
        prev_seq = Some(seq);
        if seq > clean_seq {
            newer += 1;
        }
    }
    Ok(newer)
}

/// Validates and filters journal entries strictly newer than `clean_seq`.
///
/// Rejects non-monotonic sequence numbers and caps total replayed entries at
/// [`MAX_JOURNAL_REPLAY_ENTRIES`].
pub fn filter_replay_entries(clean_seq: u64, entries: &[JsetEntry]) -> Result<Vec<JsetEntry>> {
    if entries.len() > MAX_JOURNAL_REPLAY_ENTRIES {
        return Err(BchError::NodeCycle);
    }
    let mut prev_seq: Option<u64> = None;
    let mut out = Vec::new();
    for entry in entries {
        if let Some(prev) = prev_seq
            && entry.seq <= prev
        {
            return Err(BchError::InvalidJournal);
        }
        prev_seq = Some(entry.seq);
        if entry.seq > clean_seq {
            out.push(entry.clone());
        }
    }
    Ok(out)
}
