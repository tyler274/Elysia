//! XFS journal log framing (`XLOG_HEADER_MAGIC_NUM = 0xFEEDBABA`), CRC32C, and replay.

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::sb::{XFS_POISON_U32, XFS_POISON_U64, read_be_u32, read_be_u64};
use alloc::vec::Vec;

/// On-disk XFS log record header magic.
pub const XLOG_HEADER_MAGIC_NUM: u32 = 0xfeed_baba;
/// Header size of an encoded log record frame (bytes).
pub const XLOG_REC_HEADER_SIZE: usize = 32;
/// Byte offset of CRC32C inside [`XLOG_REC_HEADER_SIZE`].
pub const XLOG_CRC_OFFSET: usize = 24;

/// A framed XFS journal log record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    /// Monotonically increasing log sequence number (`lsn`).
    pub lsn: u64,
    /// Cycle number.
    pub cycle: u32,
    /// Target inode affected by this metadata operation.
    pub target_ino: u64,
    /// Operation payload bytes.
    pub payload: Vec<u8>,
}

impl LogRecord {
    /// Encodes this log record into a framed big-endian byte buffer with CRC32C.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = alloc::vec![0u8; XLOG_REC_HEADER_SIZE + self.payload.len()];
        out[0..4].copy_from_slice(&XLOG_HEADER_MAGIC_NUM.to_be_bytes());
        out[4..8].copy_from_slice(&self.cycle.to_be_bytes());
        out[8..16].copy_from_slice(&self.lsn.to_be_bytes());
        out[16..20].copy_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out[20..24].copy_from_slice(&(self.target_ino as u32).to_be_bytes());
        out[XLOG_REC_HEADER_SIZE..].copy_from_slice(&self.payload);
        xfs_write_crc(&mut out, XLOG_CRC_OFFSET);
        out
    }

    /// Decodes and CRC32C-verifies a framed XFS journal log record.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidLogRecord`] or [`XfsError::BadCrc`] on corruption.
    pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
        if buf.len() < XLOG_REC_HEADER_SIZE {
            return Err(XfsError::InvalidLogRecord);
        }
        if read_be_u32(buf, 0) != XLOG_HEADER_MAGIC_NUM {
            return Err(XfsError::InvalidLogRecord);
        }
        let payload_len = read_be_u32(buf, 16) as usize;
        let expected_len = XLOG_REC_HEADER_SIZE
            .checked_add(payload_len)
            .ok_or(XfsError::Overflow)?;
        if buf.len() < expected_len {
            return Err(XfsError::InvalidLogRecord);
        }
        if !xfs_check_crc(&buf[..expected_len], XLOG_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        let cycle = read_be_u32(buf, 4);
        let lsn = read_be_u64(buf, 8);
        let target_ino = read_be_u32(buf, 20);
        if cycle == XFS_POISON_U32
            || lsn == XFS_POISON_U64
            || target_ino == 0
            || target_ino == XFS_POISON_U32
        {
            return Err(XfsError::InvalidLogRecord);
        }
        Ok(Self {
            cycle,
            lsn,
            target_ino: target_ino as u64,
            payload: buf[XLOG_REC_HEADER_SIZE..expected_len].to_vec(),
        })
    }
}

/// Validates strictly increasing LSN order across a sequence of decoded records
/// and filters out already-applied records (`lsn <= last_checkpoint_lsn`).
pub fn records_to_replay(
    records: &[LogRecord],
    last_checkpoint_lsn: u64,
) -> Result<Vec<&LogRecord>, XfsError> {
    let mut prev: Option<u64> = None;
    let mut pending = Vec::new();
    for rec in records {
        if let Some(p) = prev
            && rec.lsn <= p
        {
            return Err(XfsError::InvalidLogRecord);
        }
        prev = Some(rec.lsn);
        if rec.lsn > last_checkpoint_lsn {
            pending.push(rec);
        }
    }
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_frame_roundtrip_tamper_and_idempotent_replay() {
        let r1 = LogRecord {
            lsn: 10,
            cycle: 1,
            target_ino: 128,
            payload: alloc::vec![1, 2, 3, 4],
        };
        let r2 = LogRecord {
            lsn: 11,
            cycle: 1,
            target_ino: 129,
            payload: alloc::vec![5, 6],
        };
        let mut raw = r1.encode();
        assert_eq!(LogRecord::decode(&raw).unwrap(), r1);
        raw[XLOG_REC_HEADER_SIZE] ^= 0xff;
        assert_eq!(LogRecord::decode(&raw), Err(XfsError::BadCrc));

        let all = alloc::vec![r1, r2];
        assert_eq!(records_to_replay(&all, 10).unwrap().len(), 1);
        assert_eq!(records_to_replay(&all, 11).unwrap().len(), 0);
    }
}
