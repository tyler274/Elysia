//! Sync 4 KiB block-device abstraction and in-memory test/staging device.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::{BchError, Result};
use crate::sb::BCH_BLKSIZE;

/// Contiguous block range queued for TRIM/discard after bucket reclamation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscardRange {
    /// Starting 4 KiB block index.
    pub start_blk: u64,
    /// Number of contiguous 4 KiB blocks.
    pub len_blks: u64,
}

/// Minimal synchronous block device trait backing [`crate::Bcachefs`].
pub trait BlockDev {
    /// Logical block size in bytes (must equal [`BCH_BLKSIZE`] = 4096).
    fn block_size(&self) -> usize {
        BCH_BLKSIZE
    }

    /// Total capacity in 4 KiB blocks.
    fn block_count(&self) -> u64;

    /// Reads one 4 KiB block at `blkaddr` into `out`.
    fn read_block(&self, blkaddr: u64, out: &mut [u8; BCH_BLKSIZE]) -> Result<()>;

    /// Writes one 4 KiB block from `data` to `blkaddr`.
    fn write_block(&mut self, blkaddr: u64, data: &[u8; BCH_BLKSIZE]) -> Result<()>;

    /// Flushes volatile caches to stable storage.
    fn flush(&mut self) -> Result<()>;

    /// Optional TRIM/discard hint for a freed bucket range.
    fn discard(&mut self, _start_blk: u64, _len_blks: u64) -> Result<()> {
        Ok(())
    }
}

/// Heap-backed 4 KiB [`BlockDev`] used for unit tests, fuzzing, and staging.
#[derive(Clone, Debug)]
pub struct MemBlockDev {
    data: Vec<u8>,
    /// Recorded discard/TRIM hints emitted during bucket reclamation.
    pub discards: Vec<DiscardRange>,
    /// Number of explicit flush calls received.
    pub flushes: u64,
}

impl MemBlockDev {
    /// Allocates a zeroed in-memory device with `block_count` 4 KiB blocks.
    pub fn new(block_count: u64) -> Result<Self> {
        let byte_len = usize::try_from(
            block_count
                .checked_mul(BCH_BLKSIZE as u64)
                .ok_or(BchError::BoundsOverflow)?,
        )
        .map_err(|_| BchError::BoundsOverflow)?;
        Ok(Self {
            data: vec![0u8; byte_len],
            discards: Vec::new(),
            flushes: 0,
        })
    }

    /// Wraps an existing byte image whose length is a non-zero multiple of 4096.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() || !bytes.len().is_multiple_of(BCH_BLKSIZE) {
            return Err(BchError::InvalidBlockSize);
        }
        Ok(Self {
            data: bytes,
            discards: Vec::new(),
            flushes: 0,
        })
    }

    /// Consumes the device and returns the underlying raw bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    /// Returns a read-only view of the underlying bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns a mutable view of the underlying bytes (useful for fault injection).
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl BlockDev for MemBlockDev {
    fn block_count(&self) -> u64 {
        (self.data.len() / BCH_BLKSIZE) as u64
    }

    fn read_block(&self, blkaddr: u64, out: &mut [u8; BCH_BLKSIZE]) -> Result<()> {
        let off = usize::try_from(
            blkaddr
                .checked_mul(BCH_BLKSIZE as u64)
                .ok_or(BchError::BoundsOverflow)?,
        )
        .map_err(|_| BchError::BoundsOverflow)?;
        let end = off
            .checked_add(BCH_BLKSIZE)
            .ok_or(BchError::BoundsOverflow)?;
        let src = self.data.get(off..end).ok_or(BchError::BoundsOverflow)?;
        out.copy_from_slice(src);
        Ok(())
    }

    fn write_block(&mut self, blkaddr: u64, data: &[u8; BCH_BLKSIZE]) -> Result<()> {
        let off = usize::try_from(
            blkaddr
                .checked_mul(BCH_BLKSIZE as u64)
                .ok_or(BchError::BoundsOverflow)?,
        )
        .map_err(|_| BchError::BoundsOverflow)?;
        let end = off
            .checked_add(BCH_BLKSIZE)
            .ok_or(BchError::BoundsOverflow)?;
        let dst = self
            .data
            .get_mut(off..end)
            .ok_or(BchError::BoundsOverflow)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.flushes = self.flushes.saturating_add(1);
        Ok(())
    }

    fn discard(&mut self, start_blk: u64, len_blks: u64) -> Result<()> {
        self.discards.push(DiscardRange {
            start_blk,
            len_blks,
        });
        Ok(())
    }
}
