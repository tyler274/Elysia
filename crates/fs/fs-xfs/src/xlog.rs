//! On-disk XFS v5 internal journal (`XLOG` / CIL) ring writer, checkpoint, and replay.

use crate::XfsError;
use crate::block_dev::XfsBlockDevice;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::log::XLOG_HEADER_MAGIC_NUM;
use crate::sb::{read_be_u32, read_be_u64};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// On-disk XFS v5 native log record header magic (`0xFEED_BABE`).
pub const XLOG_NATIVE_HEADER_MAGIC: u32 = 0xfeed_babe;
/// Fixed 512-byte sector-aligned XLOG transaction record header size.
pub const XLOG_SECTOR_HDR_SIZE: usize = 64;
/// Byte offset of CRC32C in [`XLOG_SECTOR_HDR_SIZE`].
pub const XLOG_SECTOR_CRC_OFFSET: usize = 56;
/// On-disk XLOG transaction operation tag: committed metadata frame.
pub const XLOG_OP_COMMIT: u32 = 1;
/// On-disk XLOG transaction operation tag: clean checkpoint / unmount marker.
pub const XLOG_OP_CHECKPOINT: u32 = 2;

/// Decoded on-disk XLOG transaction frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XlogFrame {
    /// Monotonic log sequence number (`lsn`).
    pub lsn: u64,
    /// Log wrap cycle (`>= 1`).
    pub cycle: u32,
    /// Operation tag ([`XLOG_OP_COMMIT`] or [`XLOG_OP_CHECKPOINT`]).
    pub op_kind: u32,
    /// Target inode number associated with the transaction.
    pub target_ino: u64,
    /// Serialized metadata intent payload.
    pub payload: Vec<u8>,
}

impl XlogFrame {
    /// Encodes this frame padded to a 512-byte sector boundary with CRC32C.
    #[must_use]
    pub fn encode_sector_aligned(&self, uuid: [u8; 16]) -> Vec<u8> {
        let raw_len = XLOG_SECTOR_HDR_SIZE + self.payload.len();
        let total = raw_len.next_multiple_of(512);
        let mut out = alloc::vec![0u8; total];
        out[0..4].copy_from_slice(&XLOG_HEADER_MAGIC_NUM.to_be_bytes());
        out[4..8].copy_from_slice(&self.cycle.to_be_bytes());
        out[8..16].copy_from_slice(&self.lsn.to_be_bytes());
        out[16..20].copy_from_slice(&self.op_kind.to_be_bytes());
        out[20..24].copy_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out[24..32].copy_from_slice(&self.target_ino.to_be_bytes());
        out[32..48].copy_from_slice(&uuid);
        out[XLOG_SECTOR_HDR_SIZE..XLOG_SECTOR_HDR_SIZE + self.payload.len()]
            .copy_from_slice(&self.payload);
        xfs_write_crc(&mut out, XLOG_SECTOR_CRC_OFFSET);
        out
    }

    /// Decodes a sector-aligned frame starting at `buf[0..]`.
    ///
    /// Returns `Ok(None)` when encountering an empty (zeroed) slot, or
    /// `Ok(Some((frame, bytes_consumed)))` on a valid CRC32C-verified frame.
    ///
    /// # Errors
    /// Returns [`XfsError::BadCrc`] or [`XfsError::InvalidLogRecord`] on corruption.
    pub fn decode_sector_aligned(
        buf: &[u8],
        expected_uuid: &[u8; 16],
    ) -> Result<Option<(Self, usize)>, XfsError> {
        if buf.len() < 512 {
            return Err(XfsError::BufferTooShort);
        }
        let magic = read_be_u32(buf, 0);
        if magic == 0 {
            return Ok(None);
        }
        // Recognize a native XFS v5 log record header (`0xFEED_BABE`) whose UUID
        // matches at byte offset 304..320 as an already-clean log head.
        if magic == XLOG_NATIVE_HEADER_MAGIC && buf.len() >= 320 {
            let mut nuuid = [0u8; 16];
            nuuid.copy_from_slice(&buf[304..320]);
            if &nuuid == expected_uuid {
                return Ok(None);
            }
        }
        if magic != XLOG_HEADER_MAGIC_NUM {
            return Err(XfsError::InvalidLogRecord);
        }
        let payload_len = read_be_u32(buf, 20) as usize;
        let raw_len = XLOG_SECTOR_HDR_SIZE
            .checked_add(payload_len)
            .ok_or(XfsError::Overflow)?;
        let total = raw_len.next_multiple_of(512);
        if total > buf.len() {
            return Err(XfsError::InvalidLogRecord);
        }
        if !xfs_check_crc(&buf[..total], XLOG_SECTOR_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[32..48]);
        if &uuid != expected_uuid {
            return Err(XfsError::InvalidLogRecord);
        }
        let cycle = read_be_u32(buf, 4);
        let lsn = read_be_u64(buf, 8);
        let op_kind = read_be_u32(buf, 16);
        let target_ino = read_be_u64(buf, 24);
        if cycle == 0 || cycle == u32::MAX || lsn == 0 || lsn == u64::MAX {
            return Err(XfsError::InvalidLogRecord);
        }
        Ok(Some((
            Self {
                lsn,
                cycle,
                op_kind,
                target_ino,
                payload: buf[XLOG_SECTOR_HDR_SIZE..XLOG_SECTOR_HDR_SIZE + payload_len].to_vec(),
            },
            total,
        )))
    }
}

/// Lock-free atomic LSN fence coordinating concurrent CIL appends with checkpoints.
///
/// Bit 63 encodes an active checkpoint fence; bits `0..63` hold the last assigned LSN.
#[derive(Debug)]
pub struct XlogLsnFence {
    state: AtomicU64,
}

const CHECKPOINT_BIT: u64 = 1u64 << 63;
const LSN_MASK: u64 = !CHECKPOINT_BIT;

impl XlogLsnFence {
    /// Initializes a new fence starting at `initial_lsn`.
    #[must_use]
    pub const fn new(initial_lsn: u64) -> Self {
        Self {
            state: AtomicU64::new(initial_lsn & LSN_MASK),
        }
    }

    /// Reserves the next strictly monotonic LSN when no checkpoint fence is active.
    pub fn next_lsn(&self) -> Option<u64> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & CHECKPOINT_BIT) != 0 {
                return None;
            }
            let lsn = cur & LSN_MASK;
            let next = lsn.checked_add(1)?;
            if (next & CHECKPOINT_BIT) != 0 {
                return None;
            }
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Enters a checkpoint fence, returning the frozen LSN ceiling.
    pub fn begin_checkpoint(&self) -> u64 {
        self.state.fetch_or(CHECKPOINT_BIT, Ordering::AcqRel) & LSN_MASK
    }

    /// Releases the checkpoint fence while preserving the monotonic LSN counter.
    pub fn end_checkpoint(&self) {
        self.state.fetch_and(LSN_MASK, Ordering::Release);
    }

    /// Returns the latest reserved LSN without modifying state.
    #[must_use]
    pub fn current_lsn(&self) -> u64 {
        self.state.load(Ordering::Acquire) & LSN_MASK
    }
}

/// On-disk XFS internal journal manager operating over `[base_byte, base_byte + len_bytes)`.
#[derive(Debug)]
pub struct XlogRing {
    base_byte: u64,
    len_bytes: u64,
    write_off: u64,
    cycle: u32,
    uuid: [u8; 16],
    checkpoint_lsn: u64,
    /// When mounted on a clean native XFS v5 log (`0xFEED_BABE`), remember its
    /// initial 1024-byte clean unmount record (header + payload sector) so
    /// `checkpoint_clean` restores a valid clean log that `xfs_repair -n` exits `0` on.
    native_clean_head: Option<[u8; 1024]>,
    fence: XlogLsnFence,
}

impl XlogRing {
    /// Creates a ring handle bound to an internal XFS journal region.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if `len_bytes` is smaller than 2 sectors.
    pub fn new(base_byte: u64, len_bytes: u64, uuid: [u8; 16]) -> Result<Self, XfsError> {
        if len_bytes < 1024 || (len_bytes % 512) != 0 {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(Self {
            base_byte,
            len_bytes,
            write_off: 0,
            cycle: 1,
            uuid,
            checkpoint_lsn: 0,
            native_clean_head: None,
            fence: XlogLsnFence::new(0),
        })
    }

    /// Returns the latest checkpointed LSN.
    #[must_use]
    pub const fn checkpoint_lsn(&self) -> u64 {
        self.checkpoint_lsn
    }

    /// Zeroes the entire journal region on disk (clean `mkfs` / unmount state).
    ///
    /// # Errors
    /// Returns [`XfsError`] if writing to the backing device fails.
    pub fn zero_clean<D: XfsBlockDevice>(&mut self, dev: &mut D) -> Result<(), XfsError> {
        let zero = alloc::vec![0u8; 4096];
        let mut off = 0u64;
        while off < self.len_bytes {
            let chunk = ((self.len_bytes - off) as usize).min(zero.len());
            dev.write_bytes(self.base_byte + off, &zero[..chunk])?;
            off += chunk as u64;
        }
        self.write_off = 0;
        Ok(())
    }

    /// Appends a committed metadata frame into the on-disk journal ring.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidLogRecord`] if a checkpoint fence blocks allocation
    /// or the frame exceeds ring capacity.
    pub fn append_commit<D: XfsBlockDevice>(
        &mut self,
        dev: &mut D,
        target_ino: u64,
        payload: &[u8],
    ) -> Result<u64, XfsError> {
        let lsn = self.fence.next_lsn().ok_or(XfsError::InvalidLogRecord)?;
        let frame = XlogFrame {
            lsn,
            cycle: self.cycle,
            op_kind: XLOG_OP_COMMIT,
            target_ino,
            payload: payload.to_vec(),
        };
        let encoded = frame.encode_sector_aligned(self.uuid);
        let enc_len = encoded.len() as u64;
        if enc_len > self.len_bytes {
            return Err(XfsError::NoSpace);
        }
        if self.write_off + enc_len > self.len_bytes {
            self.write_off = 0;
            self.cycle = self.cycle.saturating_add(1);
            let wrapped = XlogFrame {
                lsn,
                cycle: self.cycle,
                op_kind: XLOG_OP_COMMIT,
                target_ino,
                payload: payload.to_vec(),
            };
            let wenc = wrapped.encode_sector_aligned(self.uuid);
            dev.write_bytes(self.base_byte, &wenc)?;
            self.write_off = wenc.len() as u64;
            return Ok(lsn);
        }
        dev.write_bytes(self.base_byte + self.write_off, &encoded)?;
        self.write_off += enc_len;
        Ok(lsn)
    }

    /// Checkpoints all prior committed frames and clears the active journal tail.
    ///
    /// # Errors
    /// Returns [`XfsError`] if persisting or flushing fails.
    pub fn checkpoint_clean<D: XfsBlockDevice>(&mut self, dev: &mut D) -> Result<u64, XfsError> {
        let frozen = self.fence.begin_checkpoint();
        // Persist dirty metadata before clearing the log ring (WAL invariant).
        let flush_res = dev.flush();
        let res = match flush_res {
            Ok(()) => {
                self.checkpoint_lsn = frozen;
                if let Some(clean_hdr) = self.native_clean_head {
                    // Only rewrite sectors we touched; keep the native XFS clean unmount record intact.
                    if self.write_off > 0 {
                        let zero = alloc::vec![0u8; 512];
                        let mut off = 1024u64;
                        while off < self.write_off {
                            dev.write_bytes(self.base_byte + off, &zero)?;
                            off += 512;
                        }
                        dev.write_bytes(self.base_byte, &clean_hdr)?;
                    }
                    self.write_off = 0;
                } else {
                    self.zero_clean(dev)?;
                }
                dev.flush()
            }
            Err(e) => Err(e),
        };
        self.fence.end_checkpoint();
        res.map(|()| frozen)
    }

    /// Scans the on-disk journal ring and returns all valid committed frames strictly
    /// newer than the latest checkpoint marker.
    ///
    /// # Errors
    /// Returns [`XfsError::BadCrc`] or [`XfsError::InvalidLogRecord`] if a frame is tampered
    /// or violates strict LSN ordering.
    pub fn scan_pending<D: XfsBlockDevice>(&mut self, dev: &D) -> Result<Vec<XlogFrame>, XfsError> {
        let mut off = 0u64;
        let mut prev_lsn = 0u64;
        let mut highest_ckpt = self.checkpoint_lsn;
        let mut all_frames = Vec::new();
        let mut hdr = [0u8; 512];
        while off + 512 <= self.len_bytes {
            dev.read_bytes(self.base_byte + off, &mut hdr)?;
            let magic = read_be_u32(&hdr, 0);
            if magic == 0 {
                break;
            }
            if magic == XLOG_NATIVE_HEADER_MAGIC {
                let mut nuuid = [0u8; 16];
                nuuid.copy_from_slice(&hdr[304..320]);
                if nuuid == self.uuid {
                    // Preserve clean native XFS v5 log unmount record written by mkfs.xfs / Linux XFS.
                    if off == 0 && self.len_bytes >= 1024 {
                        let mut saved = [0u8; 1024];
                        dev.read_bytes(self.base_byte, &mut saved)?;
                        self.native_clean_head = Some(saved);
                    }
                    break;
                }
                return Err(XfsError::InvalidLogRecord);
            }
            if magic != XLOG_HEADER_MAGIC_NUM {
                return Err(XfsError::InvalidLogRecord);
            }
            let payload_len = read_be_u32(&hdr, 20) as usize;
            let raw_len = XLOG_SECTOR_HDR_SIZE
                .checked_add(payload_len)
                .ok_or(XfsError::Overflow)?;
            let total = raw_len.next_multiple_of(512);
            if off + total as u64 > self.len_bytes {
                return Err(XfsError::InvalidLogRecord);
            }
            let mut full = alloc::vec![0u8; total];
            dev.read_bytes(self.base_byte + off, &mut full)?;
            let Some((frame, consumed)) = XlogFrame::decode_sector_aligned(&full, &self.uuid)?
            else {
                break;
            };
            if frame.lsn <= prev_lsn {
                return Err(XfsError::InvalidLogRecord);
            }
            prev_lsn = frame.lsn;
            self.cycle = frame.cycle;
            if frame.op_kind == XLOG_OP_CHECKPOINT {
                highest_ckpt = highest_ckpt.max(frame.lsn);
            } else {
                all_frames.push(frame);
            }
            off += consumed as u64;
        }
        self.write_off = off;
        self.checkpoint_lsn = highest_ckpt;
        self.fence = XlogLsnFence::new(prev_lsn);
        Ok(all_frames
            .into_iter()
            .filter(|f| f.lsn > highest_ckpt)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;

    #[test]
    fn xlog_append_replay_tamper_and_checkpoint() {
        let uuid = [0x33; 16];
        let mut dev = MemBlockDevice::new(8192);
        let mut ring = XlogRing::new(0, 8192, uuid).unwrap();
        let l1 = ring.append_commit(&mut dev, 64, b"create:a").unwrap();
        let l2 = ring.append_commit(&mut dev, 65, b"write:a").unwrap();
        assert_eq!((l1, l2), (1, 2));

        let mut remount = XlogRing::new(0, 8192, uuid).unwrap();
        let pending = remount.scan_pending(&dev).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].payload, b"create:a");
        assert_eq!(pending[1].payload, b"write:a");

        // Corrupt a byte inside frame 1 and verify fail-closed CRC rejection.
        let mut bad = dev.clone();
        bad.write_bytes(64, &[0xff]).unwrap();
        assert_eq!(remount.scan_pending(&bad), Err(XfsError::BadCrc));

        // Clean checkpoint clears pending frames and persists flush.
        let ckpt = ring.checkpoint_clean(&mut dev).unwrap();
        assert_eq!(ckpt, 2);
        assert!(dev.flush_count() >= 2);
        let mut after = XlogRing::new(0, 8192, uuid).unwrap();
        assert!(after.scan_pending(&dev).unwrap().is_empty());
    }
}
