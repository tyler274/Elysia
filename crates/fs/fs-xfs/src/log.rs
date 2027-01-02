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
        let mut hdr = [0u8; XLOG_REC_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&XLOG_HEADER_MAGIC_NUM.to_be_bytes());
        hdr[4..8].copy_from_slice(&self.cycle.to_be_bytes());
        hdr[8..16].copy_from_slice(&self.lsn.to_be_bytes());
        hdr[16..20].copy_from_slice(&(self.payload.len() as u32).to_be_bytes());
        hdr[20..24].copy_from_slice(&(self.target_ino as u32).to_be_bytes());
        // Avoid zero-filling the entire payload before copy_from_slice.
        let mut out = Vec::with_capacity(XLOG_REC_HEADER_SIZE + self.payload.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&self.payload);
        xfs_write_crc(&mut out, XLOG_CRC_OFFSET);
        out
    }

    /// Decodes and CRC32C-verifies a framed XFS journal log record.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidLogRecord`] or [`XfsError::BadCrc`] on corruption.
    pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
        let payload = verified_payload(buf)?;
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
            payload: payload.to_vec(),
        })
    }
}

// A caller may supply several records. The CRC protects only the first.
fn verified_payload(buf: &[u8]) -> Result<&[u8], XfsError> {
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
    Ok(&buf[XLOG_REC_HEADER_SIZE..expected_len])
}

/// Validates strictly increasing LSN order across `records` and returns the
/// index of the first record with `lsn > last_checkpoint_lsn`, if any.
fn records_to_replay_start(
    records: &[LogRecord],
    last_checkpoint_lsn: u64,
) -> Result<Option<usize>, XfsError> {
    let mut prev: Option<u64> = None;
    let mut first_pending: Option<usize> = None;
    for (i, rec) in records.iter().enumerate() {
        if let Some(p) = prev
            && rec.lsn <= p
        {
            return Err(XfsError::InvalidLogRecord);
        }
        prev = Some(rec.lsn);
        if first_pending.is_none() && rec.lsn > last_checkpoint_lsn {
            first_pending = Some(i);
        }
    }
    Ok(first_pending)
}

/// Validates strictly increasing LSN order across a sequence of decoded records
/// and returns the exact pending suffix (`lsn > last_checkpoint_lsn`) in a single
/// allocation.
pub fn records_to_replay(
    records: &[LogRecord],
    last_checkpoint_lsn: u64,
) -> Result<Vec<&LogRecord>, XfsError> {
    let Some(start) = records_to_replay_start(records, last_checkpoint_lsn)? else {
        return Ok(Vec::new());
    };
    Ok(records[start..].iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_payload_delimits_first_record_and_rejects_reserved_values() {
        let rec = LogRecord {
            lsn: 1,
            cycle: 1,
            target_ino: 1,
            payload: Vec::new(),
        };
        let raw = rec.encode();
        assert_eq!(LogRecord::decode(&raw), Ok(rec.clone()));
        assert_eq!(
            LogRecord::decode(&[raw.clone(), raw].concat()),
            Ok(rec.clone())
        );
        for invalid in [
            LogRecord {
                cycle: u32::MAX,
                ..rec.clone()
            },
            LogRecord {
                lsn: u64::MAX,
                ..rec.clone()
            },
            LogRecord {
                target_ino: 0,
                ..rec.clone()
            },
            LogRecord {
                target_ino: u64::from(u32::MAX),
                ..rec
            },
        ] {
            assert_eq!(
                LogRecord::decode(&invalid.encode()),
                Err(XfsError::InvalidLogRecord)
            );
        }
    }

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
        assert_eq!(records_to_replay(&all, 9).unwrap().len(), 2);

        // Non-monotonic LSN after first_pending must still be rejected.
        let bad = alloc::vec![
            LogRecord {
                lsn: 10,
                cycle: 1,
                target_ino: 128,
                payload: alloc::vec![],
            },
            LogRecord {
                lsn: 12,
                cycle: 1,
                target_ino: 128,
                payload: alloc::vec![],
            },
            LogRecord {
                lsn: 11,
                cycle: 1,
                target_ino: 128,
                payload: alloc::vec![],
            },
        ];
        assert_eq!(records_to_replay(&bad, 5), Err(XfsError::InvalidLogRecord));
    }
}

#[cfg(any(kani, test))]
mod kani_proofs {
    use super::*;

    #[cfg(kani)]
    #[kani::proof]
    fn kani_log_replay_suffix_strictly_increasing_and_filtered() {
        assert_replay_suffix([kani::any(), kani::any(), kani::any()], kani::any());
    }

    #[test]
    fn replay_checkpoint_boundaries_and_disordered_prefixes() {
        for lsns in [[1, 2, 3], [1, 1, 2], [3, 2, 1], [1, 3, 2], [0, 1, u64::MAX]] {
            for checkpoint in [0, 1, 2, 3, u64::MAX] {
                assert_replay_suffix(lsns, checkpoint);
            }
        }
    }

    fn assert_replay_suffix([l0, l1, l2]: [u64; 3], cp: u64) {
        let recs = [
            LogRecord {
                lsn: l0,
                cycle: 1,
                target_ino: 1,
                payload: Vec::new(),
            },
            LogRecord {
                lsn: l1,
                cycle: 1,
                target_ino: 2,
                payload: Vec::new(),
            },
            LogRecord {
                lsn: l2,
                cycle: 1,
                target_ino: 3,
                payload: Vec::new(),
            },
        ];
        match records_to_replay_start(&recs, cp) {
            Ok(start) => {
                assert!(l0 < l1 && l1 < l2);
                let pending_len = match start {
                    Some(s) => {
                        assert!(s < 3);
                        assert!(recs[s].lsn > cp);
                        if s > 0 {
                            assert!(recs[s - 1].lsn <= cp);
                        }
                        3 - s
                    }
                    None => {
                        assert!(l2 <= cp);
                        0
                    }
                };
                let expected = usize::from(l0 > cp) + usize::from(l1 > cp) + usize::from(l2 > cp);
                assert_eq!(pending_len, expected);
            }
            Err(XfsError::InvalidLogRecord) => {
                assert!(!(l0 < l1 && l1 < l2));
            }
            Err(_) => panic!("unexpected error variant"),
        }
    }
}
