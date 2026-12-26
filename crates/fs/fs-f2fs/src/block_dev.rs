//! Block device abstraction and in-memory test backend for F2FS.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::{F2fsError, Result};
use crate::sb::F2FS_BLKSIZE;

/// Synchronous 4 KiB-block storage backend used by `fs-f2fs`.
pub trait BlockDev {
    /// Logical block size in bytes (F2FS requires `4096`).
    fn block_size(&self) -> usize {
        F2FS_BLKSIZE
    }

    /// Total number of 4 KiB blocks addressable on the device.
    fn block_count(&self) -> u64;

    /// Reads exactly one 4 KiB block at `blkaddr` into `out`.
    fn read_block(&self, blkaddr: u64, out: &mut [u8; F2FS_BLKSIZE]) -> Result<()>;

    /// Writes exactly one 4 KiB block from `data` to `blkaddr`.
    fn write_block(&mut self, blkaddr: u64, data: &[u8; F2FS_BLKSIZE]) -> Result<()>;

    /// Flushes all pending writes to durable storage.
    fn flush(&mut self) -> Result<()>;

    /// Issues a TRIM/discard hint for `[start_blk, start_blk + len_blks)`.
    fn discard(&mut self, _start_blk: u64, _len_blks: u64) -> Result<()> {
        Ok(())
    }
}

/// Recorded TRIM/discard range from [`MemBlockDev`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscardRange {
    /// Starting 4 KiB block address.
    pub start_blk: u64,
    /// Number of contiguous 4 KiB blocks discarded.
    pub len_blks: u64,
}

/// In-memory 4 KiB block device for host testing, fuzzing, and `mkfs.f2fs` interop.
#[derive(Clone, Debug)]
pub struct MemBlockDev {
    data: Vec<u8>,
    /// Recorded discard ranges issued since creation or last clear.
    pub discards: Vec<DiscardRange>,
    /// Number of `flush` calls executed.
    pub flush_count: u64,
}

impl MemBlockDev {
    /// Creates a zero-initialized in-memory block device holding `blocks` 4 KiB blocks.
    pub fn new(blocks: u64) -> Result<Self> {
        let byte_len = usize::try_from(
            blocks
                .checked_mul(F2FS_BLKSIZE as u64)
                .ok_or(F2fsError::BoundsOverflow)?,
        )
        .map_err(|_| F2fsError::BoundsOverflow)?;
        Ok(Self {
            data: vec![0u8; byte_len],
            discards: Vec::new(),
            flush_count: 0,
        })
    }

    /// Wraps an existing raw image buffer (length must be a multiple of 4096).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() || bytes.len() % F2FS_BLKSIZE != 0 {
            return Err(F2fsError::InvalidGeometry);
        }
        Ok(Self {
            data: bytes,
            discards: Vec::new(),
            flush_count: 0,
        })
    }

    /// Returns a read-only view of the underlying raw disk bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns a mutable view of the underlying raw disk bytes (for fault injection tests).
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Consumes the device and returns its backing byte buffer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
}

impl BlockDev for MemBlockDev {
    fn block_count(&self) -> u64 {
        (self.data.len() / F2FS_BLKSIZE) as u64
    }

    fn read_block(&self, blkaddr: u64, out: &mut [u8; F2FS_BLKSIZE]) -> Result<()> {
        let off = usize::try_from(
            blkaddr
                .checked_mul(F2FS_BLKSIZE as u64)
                .ok_or(F2fsError::BoundsOverflow)?,
        )
        .map_err(|_| F2fsError::BoundsOverflow)?;
        let end = off
            .checked_add(F2FS_BLKSIZE)
            .ok_or(F2fsError::BoundsOverflow)?;
        let src = self.data.get(off..end).ok_or(F2fsError::BoundsOverflow)?;
        out.copy_from_slice(src);
        Ok(())
    }

    fn write_block(&mut self, blkaddr: u64, data: &[u8; F2FS_BLKSIZE]) -> Result<()> {
        let off = usize::try_from(
            blkaddr
                .checked_mul(F2FS_BLKSIZE as u64)
                .ok_or(F2fsError::BoundsOverflow)?,
        )
        .map_err(|_| F2fsError::BoundsOverflow)?;
        let end = off
            .checked_add(F2FS_BLKSIZE)
            .ok_or(F2fsError::BoundsOverflow)?;
        let dst = self
            .data
            .get_mut(off..end)
            .ok_or(F2fsError::BoundsOverflow)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.flush_count = self.flush_count.saturating_add(1);
        Ok(())
    }

    fn discard(&mut self, start_blk: u64, len_blks: u64) -> Result<()> {
        let end_blk = start_blk
            .checked_add(len_blks)
            .ok_or(F2fsError::BoundsOverflow)?;
        if end_blk > self.block_count() {
            return Err(F2fsError::BoundsOverflow);
        }
        self.discards.push(DiscardRange {
            start_blk,
            len_blks,
        });
        Ok(())
    }
}
