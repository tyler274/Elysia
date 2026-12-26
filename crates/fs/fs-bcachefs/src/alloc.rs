//! Bucket allocator with generation counters and TRIM/discard queueing.

use alloc::vec;
use alloc::vec::Vec;

use crate::block_dev::DiscardRange;
use crate::error::{BchError, Result};
use crate::sb::BCH_BLKSIZE;

/// Default blocks per allocation bucket (`8` x 4 KiB = `32 KiB`, matching `bcachefs format`).
pub const DEFAULT_BLOCKS_PER_BUCKET: u32 = 8;

/// Bucket data classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BucketDataType {
    /// Bucket is unallocated and eligible for reuse.
    Free = 0,
    /// Superblock reservation.
    Sb = 1,
    /// Journal ring bucket.
    Journal = 2,
    /// Btree metadata bucket.
    Btree = 3,
    /// User file/directory data bucket.
    User = 4,
}

/// Metadata tracking one allocation bucket on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocBucket {
    /// Wrap-around bucket generation counter.
    pub generation: u8,
    /// Current data classification.
    pub data_type: BucketDataType,
    /// Dirty (live) 4 KiB blocks inside this bucket (`0..=blocks_per_bucket`).
    pub dirty_blocks: u32,
}

impl Default for AllocBucket {
    fn default() -> Self {
        Self {
            generation: 0,
            data_type: BucketDataType::Free,
            dirty_blocks: 0,
        }
    }
}

/// Manages bucket allocation, generation bumps, and TRIM/discard hints.
#[derive(Clone, Debug)]
pub struct BucketAllocator {
    /// Number of 4 KiB blocks per bucket.
    pub blocks_per_bucket: u32,
    /// First bucket index available for general allocation (after SB/journal).
    pub first_alloc_bucket: u32,
    /// Per-bucket state table.
    pub buckets: Vec<AllocBucket>,
    /// Queued TRIM/discard ranges emitted when buckets return to `Free`.
    pub pending_discards: Vec<DiscardRange>,
}

impl BucketAllocator {
    /// Creates a new bucket allocator over `bucket_count` buckets.
    pub fn new(bucket_count: u32, blocks_per_bucket: u32, first_alloc_bucket: u32) -> Result<Self> {
        if bucket_count == 0 || blocks_per_bucket == 0 || first_alloc_bucket >= bucket_count {
            return Err(BchError::InvalidGeometry);
        }
        let mut buckets = vec![AllocBucket::default(); bucket_count as usize];
        for slot in buckets.iter_mut().take(first_alloc_bucket as usize) {
            slot.data_type = BucketDataType::Sb;
            slot.dirty_blocks = blocks_per_bucket;
        }
        Ok(Self {
            blocks_per_bucket,
            first_alloc_bucket,
            buckets,
            pending_discards: Vec::new(),
        })
    }

    /// Allocates one free bucket for `data_type`, returning `(bucket_idx, generation, start_blk)`.
    pub fn alloc_bucket(&mut self, data_type: BucketDataType) -> Result<(u32, u8, u64)> {
        if data_type == BucketDataType::Free {
            return Err(BchError::InvalidBucket);
        }
        for idx in self.first_alloc_bucket as usize..self.buckets.len() {
            if self.buckets[idx].data_type == BucketDataType::Free {
                let b = &mut self.buckets[idx];
                b.generation = b.generation.wrapping_add(1);
                b.data_type = data_type;
                b.dirty_blocks = self.blocks_per_bucket;
                let start_blk = u64::from(idx as u32)
                    .checked_mul(u64::from(self.blocks_per_bucket))
                    .ok_or(BchError::BoundsOverflow)?;
                return Ok((idx as u32, b.generation, start_blk));
            }
        }
        Err(BchError::NoSpace)
    }

    /// Releases a previously allocated bucket and queues a TRIM/discard hint.
    pub fn free_bucket(&mut self, bucket_idx: u32) -> Result<()> {
        if bucket_idx < self.first_alloc_bucket {
            return Err(BchError::InvalidBucket);
        }
        let b = self
            .buckets
            .get_mut(bucket_idx as usize)
            .ok_or(BchError::InvalidBucket)?;
        if b.data_type == BucketDataType::Free {
            return Err(BchError::InvalidBucket);
        }
        b.data_type = BucketDataType::Free;
        b.dirty_blocks = 0;
        let start_blk = u64::from(bucket_idx)
            .checked_mul(u64::from(self.blocks_per_bucket))
            .ok_or(BchError::BoundsOverflow)?;
        self.pending_discards.push(DiscardRange {
            start_blk,
            len_blks: u64::from(self.blocks_per_bucket),
        });
        Ok(())
    }

    /// Returns the number of currently free buckets.
    #[must_use]
    pub fn free_bucket_count(&self) -> u32 {
        self.buckets
            .iter()
            .filter(|b| b.data_type == BucketDataType::Free)
            .count() as u32
    }

    /// Returns the total usable byte capacity across allocatable buckets.
    #[must_use]
    pub fn usable_bytes(&self) -> u64 {
        let usable = (self.buckets.len() as u64).saturating_sub(u64::from(self.first_alloc_bucket));
        usable
            .saturating_mul(u64::from(self.blocks_per_bucket))
            .saturating_mul(BCH_BLKSIZE as u64)
    }

    /// Drains all queued TRIM/discard ranges.
    pub fn take_discards(&mut self) -> Vec<DiscardRange> {
        core::mem::take(&mut self.pending_discards)
    }
}
