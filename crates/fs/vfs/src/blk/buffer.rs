//! Block I/O buffer management.

use core::mem;

use crate::{
    BlockDevice,
    blk::cache::{
        BlockCache, DEFAULT_BUFFER_CACHE_BYTES, DEFAULT_READAHEAD_BYTES, compute_readahead_blocks,
        next_miss_run,
    },
};
use elysia_core::{
    CpuOps,
    error::{IoError, Result},
    pod::{self, Pod},
};
use sync::mutex::Mutex;

use alloc::{boxed::Box, vec, vec::Vec};

/// Maximum optimistic read retries on concurrent cache-generation bumps before
/// serializing one linearizable read under `write_lock`.
const MAX_READ_BLOCK_RETRIES: usize = 8;

/// A cached buffer providing byte-level access to an underlying [`BlockDevice`].
///
/// Translates byte offsets and lengths into block-based operations backed by a
/// bounded write-through [`BlockCache`] (default `64 MiB` / `16,384` `4 KiB`
/// blocks, allocated lazily) with contiguous read-ahead up to `64 KiB` (`16`
/// blocks) on sized devices.
///
/// Parameterized by `CPU: CpuOps` so the internal mutexes use real
/// IRQ-save/restore (`SpinLockIrq`) on preemptive SMP kernels.
///
/// Lock order: `write_lock -> cache`.
pub struct BlockBuffer<CPU: CpuOps> {
    dev: Box<dyn BlockDevice>,
    block_size: usize,
    write_lock: Mutex<(), CPU>,
    cache: Mutex<BlockCache, CPU>,
}

impl<CPU: CpuOps> BlockBuffer<CPU> {
    /// Creates a new `BlockBuffer` with the default `64 MiB` (`16,384`-slot)
    /// write-through block cache.
    pub fn new(dev: Box<dyn BlockDevice>) -> Self {
        Self::with_cache_bytes(dev, DEFAULT_BUFFER_CACHE_BYTES)
    }

    /// Creates a new `BlockBuffer` with a custom cache byte budget (`0` disables
    /// caching).
    pub fn with_cache_bytes(dev: Box<dyn BlockDevice>, max_cache_bytes: usize) -> Self {
        let block_size = dev.block_size();
        let cache = Mutex::new(BlockCache::new(block_size, max_cache_bytes));
        Self {
            dev,
            block_size,
            write_lock: Mutex::new(()),
            cache,
        }
    }

    /// Returns `(hits, misses, cached_blocks)` for observability and tests.
    pub async fn cache_stats(&self) -> (u64, u64, usize) {
        let cache = self.cache.lock().await;
        (cache.hits(), cache.misses(), cache.len())
    }

    async fn read_blocks_once(
        &self,
        offset: u64,
        len: usize,
        force_insert: bool,
    ) -> Result<Option<(Vec<u8>, usize)>> {
        let block_size = self.block_size as u64;
        if block_size == 0 {
            return Err(IoError::OutOfBounds.into());
        }

        let end_offset = offset.checked_add(len as u64).ok_or(IoError::OutOfBounds)?;
        let start_block = offset / block_size;
        let end_block = (end_offset - 1) / block_size;
        let num_blocks = end_block - start_block + 1;
        let block_count = usize::try_from(num_blocks).map_err(|_| IoError::OutOfBounds)?;
        let temp_len = block_count
            .checked_mul(self.block_size)
            .ok_or(IoError::OutOfBounds)?;

        let mut temp_buf = vec![0u8; temp_len];
        let mut hit_mask = vec![false; block_count];
        let (hits, gen_before, capacity) = {
            let mut cache = self.cache.lock().await;
            let hits = cache.fill_hits(start_block, &mut temp_buf, &mut hit_mask);
            (hits, cache.generation(), cache.capacity())
        };
        let start = (offset % block_size) as usize;
        if hits == hit_mask.len() {
            return Ok(Some((temp_buf, start)));
        }

        let ra_target =
            compute_readahead_blocks(self.block_size, DEFAULT_READAHEAD_BYTES).min(capacity as u64);

        while let Some((run_start, run_len)) = next_miss_run(&hit_mask) {
            let run_block = start_block
                .checked_add(run_start as u64)
                .ok_or(IoError::OutOfBounds)?;
            let byte_start = run_start * self.block_size;
            let byte_end = (run_start + run_len) * self.block_size;

            let fetch_blocks = if capacity > 0 && (run_len as u64) < ra_target {
                match self.dev.size_bytes() {
                    Some(dev_bytes) => {
                        let dev_blocks = dev_bytes / block_size;
                        if run_block < dev_blocks {
                            ra_target.min(dev_blocks - run_block).max(run_len as u64)
                        } else {
                            run_len as u64
                        }
                    }
                    // Never speculatively over-read devices without a known size.
                    None => run_len as u64,
                }
            } else {
                run_len as u64
            };

            let mut filled_from_ra = false;
            if fetch_blocks > run_len as u64
                && let Some(ra_len) = usize::try_from(fetch_blocks)
                    .ok()
                    .and_then(|n| n.checked_mul(self.block_size))
                && run_block.checked_add(fetch_blocks).is_some()
            {
                let mut ra_buf = vec![0u8; ra_len];
                if self.dev.read(run_block, &mut ra_buf).await.is_ok() {
                    let req_bytes = byte_end - byte_start;
                    temp_buf[byte_start..byte_end].copy_from_slice(&ra_buf[..req_bytes]);
                    hit_mask[run_start..run_start + run_len].fill(true);

                    let cover_end = hit_mask
                        .len()
                        .min(run_start.saturating_add(fetch_blocks as usize));
                    for rel in run_len..(cover_end - run_start) {
                        let slot = run_start + rel;
                        if !hit_mask[slot] {
                            let src_start = rel * self.block_size;
                            let dst_start = slot * self.block_size;
                            temp_buf[dst_start..dst_start + self.block_size]
                                .copy_from_slice(&ra_buf[src_start..src_start + self.block_size]);
                            hit_mask[slot] = true;
                        }
                    }

                    let mut cache = self.cache.lock().await;
                    if !force_insert && cache.generation() != gen_before {
                        return Ok(None);
                    }
                    cache.insert_range(run_block, &ra_buf);
                    filled_from_ra = true;
                }
            }

            if !filled_from_ra {
                self.dev
                    .read(run_block, &mut temp_buf[byte_start..byte_end])
                    .await?;
                if capacity > 0 {
                    let mut cache = self.cache.lock().await;
                    if !force_insert && cache.generation() != gen_before {
                        return Ok(None);
                    }
                    cache.insert_range(run_block, &temp_buf[byte_start..byte_end]);
                }
                hit_mask[run_start..run_start + run_len].fill(true);
            }
        }

        Ok(Some((temp_buf, start)))
    }

    async fn read_blocks(&self, offset: u64, len: usize) -> Result<(Vec<u8>, usize)> {
        for _ in 0..MAX_READ_BLOCK_RETRIES {
            if let Some(res) = self.read_blocks_once(offset, len, false).await? {
                return Ok(res);
            }
        }
        let _write_guard = self.write_lock.lock().await;
        // Caller holds `write_lock`, so no concurrent writer can advance `generation`.
        self.read_blocks_once(offset, len, true)
            .await?
            .ok_or_else(|| IoError::OutOfBounds.into())
    }

    /// Reads a sequence of bytes starting at a specific offset.
    pub async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let len = buf.len();
        if len == 0 {
            return Ok(());
        }
        if self.block_size == 0 || offset.checked_add(len as u64).is_none() {
            return Err(IoError::OutOfBounds.into());
        }

        // Fast path: full cache hit copies straight into `buf` with zero heap allocation.
        if self.cache.lock().await.try_read_range(offset, buf) {
            return Ok(());
        }

        let (temp_buf, start) = self.read_blocks(offset, len).await?;
        let end = start + len;
        buf.copy_from_slice(&temp_buf[start..end]);

        Ok(())
    }

    /// Reads a `Pod` struct directly from the device at a given offset.
    pub async fn read_obj<T: Pod>(&self, offset: u64) -> Result<T> {
        let len = mem::size_of::<T>();
        if len == 0 {
            return Ok(pod::zeroed::<T>());
        }

        let (temp_buf, start) = self.read_blocks(offset, len).await?;
        let (value, _) =
            pod::read_from_prefix::<T>(&temp_buf[start..]).ok_or(IoError::OutOfBounds)?;
        Ok(value)
    }

    /// Writes a sequence of bytes starting at a specific offset.
    ///
    /// NOTE: This is a simple but potentially inefficient implementation that
    /// uses a read-modify-write approach for all writes.
    pub async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let len = buf.len();
        if len == 0 {
            return Ok(());
        }

        let block_size = self.block_size as u64;
        if block_size == 0 {
            return Err(IoError::OutOfBounds.into());
        }

        let end_offset = offset.checked_add(len as u64).ok_or(IoError::OutOfBounds)?;
        let start_block = offset / block_size;
        let _write_guard = self.write_lock.lock().await;
        if offset.is_multiple_of(block_size) && (len as u64).is_multiple_of(block_size) {
            let num_blocks = (len as u64) / block_size;
            return match self.dev.write(start_block, buf).await {
                Ok(()) => {
                    self.cache
                        .lock()
                        .await
                        .write_through_range(start_block, buf);
                    Ok(())
                }
                Err(err) => {
                    self.cache
                        .lock()
                        .await
                        .invalidate_range(start_block, num_blocks);
                    Err(err)
                }
            };
        }
        let end_block = (end_offset - 1) / block_size;
        let num_blocks_to_rw = end_block - start_block + 1;
        let temp_len = usize::try_from(num_blocks_to_rw)
            .ok()
            .and_then(|n| n.checked_mul(self.block_size))
            .ok_or(IoError::OutOfBounds)?;

        // Read affected blocks through the cache so RMW on hot metadata skips disk I/O.
        // Caller already holds `write_lock`, so pass `force_insert = true` to avoid re-locking.
        let (mut temp_buf, _) = self
            .read_blocks_once(start_block * block_size, temp_len, true)
            .await?
            .ok_or(IoError::OutOfBounds)?;

        // Copy the user's data into the correct position in our temporary
        // buffer.
        let start_in_temp_buf = (offset % block_size) as usize;
        let end_in_temp_buf = start_in_temp_buf + len;

        temp_buf[start_in_temp_buf..end_in_temp_buf].copy_from_slice(buf);

        // Write the entire modified buffer back to the device.
        match self.dev.write(start_block, &temp_buf).await {
            Ok(()) => {
                self.cache
                    .lock()
                    .await
                    .write_through_range(start_block, &temp_buf);
                Ok(())
            }
            Err(err) => {
                self.cache
                    .lock()
                    .await
                    .invalidate_range(start_block, num_blocks_to_rw);
                Err(err)
            }
        }
    }

    /// Forwards a sync call to the underlying device.
    pub async fn sync(&self) -> Result<()> {
        self.dev.sync().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use async_trait::async_trait;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use elysia_core::test::MockCpuOps;
    use std::sync::Mutex;

    struct MemBlkDev {
        data: Arc<Mutex<Vec<u8>>>,
        block_size: usize,
    }

    #[async_trait]
    impl BlockDevice for MemBlkDev {
        async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
            let start = usize::try_from(block_id)
                .ok()
                .and_then(|b| b.checked_mul(self.block_size))
                .ok_or(IoError::OutOfBounds)?;
            let end = start.checked_add(buf.len()).ok_or(IoError::OutOfBounds)?;
            let data = self.data.lock().unwrap();
            let slice = data.get(start..end).ok_or(IoError::OutOfBounds)?;
            buf.copy_from_slice(slice);
            Ok(())
        }

        async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
            let start = usize::try_from(block_id)
                .ok()
                .and_then(|b| b.checked_mul(self.block_size))
                .ok_or(IoError::OutOfBounds)?;
            let end = start.checked_add(buf.len()).ok_or(IoError::OutOfBounds)?;
            let mut data = self.data.lock().unwrap();
            let slice = data.get_mut(start..end).ok_or(IoError::OutOfBounds)?;
            slice.copy_from_slice(buf);
            Ok(())
        }

        fn block_size(&self) -> usize {
            self.block_size
        }

        fn size_bytes(&self) -> Option<u64> {
            Some(self.data.lock().unwrap().len() as u64)
        }

        async fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
    #[pod(crate = elysia_core)]
    struct TestHeader {
        magic: u32,
        seq: u16,
        flags: u16,
    }

    #[tokio::test]
    async fn read_obj_unaligned_and_cross_block() {
        let backing = Arc::new(Mutex::new(vec![0u8; 32]));
        let dev = MemBlkDev {
            data: backing.clone(),
            block_size: 8,
        };
        let bb = BlockBuffer::<MockCpuOps>::new(Box::new(dev));

        let hdr = TestHeader {
            magic: 0xDEAD_BEEF,
            seq: 0x1234,
            flags: 0x5678,
        };
        bb.write_at(5, pod::as_bytes(&hdr)).await.unwrap();

        let got: TestHeader = bb.read_obj(5).await.unwrap();
        assert_eq!(got, hdr);

        let mut raw = [0u8; 8];
        bb.read_at(5, &mut raw).await.unwrap();
        assert_eq!(&raw, pod::as_bytes(&hdr));

        // ZST and empty reads/writes succeed without touching blocks.
        let (): () = bb.read_obj(u64::MAX).await.unwrap();
        bb.read_at(u64::MAX, &mut []).await.unwrap();
        bb.write_at(u64::MAX, &[]).await.unwrap();

        // Out-of-bounds and offset overflow fail cleanly.
        assert!(bb.read_obj::<u64>(28).await.is_err());
        assert!(bb.read_obj::<u64>(u64::MAX - 2).await.is_err());
        assert!(bb.write_at(u64::MAX - 2, &[1, 2, 3, 4]).await.is_err());
    }

    #[tokio::test]
    async fn aligned_write_skips_rmw_read() {
        struct CountingDev {
            inner: MemBlkDev,
            reads: Arc<Mutex<usize>>,
        }
        #[async_trait]
        impl BlockDevice for CountingDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                *self.reads.lock().unwrap() += 1;
                self.inner.read(block_id, buf).await
            }
            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                self.inner.write(block_id, buf).await
            }
            fn block_size(&self) -> usize {
                self.inner.block_size()
            }
            async fn sync(&self) -> Result<()> {
                Ok(())
            }
        }
        let reads = Arc::new(Mutex::new(0usize));
        let bb = BlockBuffer::<MockCpuOps>::new(Box::new(CountingDev {
            inner: MemBlkDev {
                data: Arc::new(Mutex::new(vec![0xAAu8; 4096])),
                block_size: 512,
            },
            reads: reads.clone(),
        }));
        let payload = vec![0x5Au8; 1024];
        bb.write_at(512, &payload).await.unwrap();
        assert_eq!(*reads.lock().unwrap(), 0);
        let mut out = vec![0u8; 1024];
        bb.read_at(512, &mut out).await.unwrap();
        assert_eq!(out, payload);
        // Write-through populated blocks 1..=2 so reading them back hits cache.
        assert_eq!(*reads.lock().unwrap(), 0);
        let (hits, misses, cached) = bb.cache_stats().await;
        assert_eq!((hits, misses, cached), (2, 0, 2));
    }

    #[tokio::test]
    async fn sequential_reads_coalesce_with_readahead() {
        struct CountingDev {
            inner: MemBlkDev,
            reads: Arc<Mutex<usize>>,
        }
        #[async_trait]
        impl BlockDevice for CountingDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                *self.reads.lock().unwrap() += 1;
                self.inner.read(block_id, buf).await
            }
            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                self.inner.write(block_id, buf).await
            }
            fn block_size(&self) -> usize {
                self.inner.block_size()
            }
            fn size_bytes(&self) -> Option<u64> {
                self.inner.size_bytes()
            }
            async fn sync(&self) -> Result<()> {
                Ok(())
            }
        }
        let block_size = 4096usize;
        let num_blocks = 64usize;
        let mut data = vec![0u8; block_size * num_blocks];
        for b in 0..num_blocks {
            data[b * block_size..b * block_size + 4].copy_from_slice(&(b as u32).to_le_bytes());
        }
        let reads = Arc::new(Mutex::new(0usize));
        let bb = BlockBuffer::<MockCpuOps>::new(Box::new(CountingDev {
            inner: MemBlkDev {
                data: Arc::new(Mutex::new(data)),
                block_size,
            },
            reads: reads.clone(),
        }));
        let mut out = vec![0u8; block_size];
        for b in 0..num_blocks {
            bb.read_at((b * block_size) as u64, &mut out).await.unwrap();
            assert_eq!(&out[..4], &(b as u32).to_le_bytes());
        }
        // 64 sequential 4 KiB reads coalesce into 4 x 64 KiB read-ahead calls.
        assert_eq!(*reads.lock().unwrap(), 4);
        let (hits, misses, cached) = bb.cache_stats().await;
        assert_eq!((hits, misses, cached), (60, 4, 64));

        // Second pass is 100% served from cache.
        for b in 0..num_blocks {
            bb.read_at((b * block_size) as u64, &mut out).await.unwrap();
        }
        assert_eq!(*reads.lock().unwrap(), 4);
    }

    #[tokio::test]
    async fn readahead_clamps_to_eof_and_skips_unsized_devices() {
        struct UnsizedExactDev {
            inner: MemBlkDev,
            reads: Arc<Mutex<usize>>,
        }
        #[async_trait]
        impl BlockDevice for UnsizedExactDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                assert_eq!(buf.len(), self.inner.block_size());
                *self.reads.lock().unwrap() += 1;
                self.inner.read(block_id, buf).await
            }
            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                self.inner.write(block_id, buf).await
            }
            fn block_size(&self) -> usize {
                self.inner.block_size()
            }
            async fn sync(&self) -> Result<()> {
                Ok(())
            }
        }
        let reads = Arc::new(Mutex::new(0usize));
        let unsized_bb = BlockBuffer::<MockCpuOps>::new(Box::new(UnsizedExactDev {
            inner: MemBlkDev {
                data: Arc::new(Mutex::new(vec![0x77u8; 4096])),
                block_size: 512,
            },
            reads: reads.clone(),
        }));
        let mut buf = [0u8; 512];
        unsized_bb.read_at(3584, &mut buf).await.unwrap();
        assert_eq!(buf, [0x77u8; 512]);
        assert_eq!(*reads.lock().unwrap(), 1);
        unsized_bb.read_at(3584, &mut buf).await.unwrap();
        assert_eq!(*reads.lock().unwrap(), 1);

        // Sized read near EOF clamps cleanly to remaining 3 blocks.
        let sized_bb = BlockBuffer::<MockCpuOps>::new(Box::new(MemBlkDev {
            data: Arc::new(Mutex::new(vec![0x33u8; 3 * 512])),
            block_size: 512,
        }));
        sized_bb.read_at(512, &mut buf).await.unwrap();
        assert_eq!(buf, [0x33u8; 512]);
        let (_, _, cached) = sized_bb.cache_stats().await;
        assert_eq!(cached, 2);
    }

    #[tokio::test]
    async fn eviction_rmw_coherence_and_error_non_poisoning() {
        struct FaultyDev {
            inner: MemBlkDev,
            fail_read_gt_block: Arc<Mutex<bool>>,
            fail_all_reads: Arc<Mutex<bool>>,
            fail_all_writes: Arc<Mutex<bool>>,
        }
        #[async_trait]
        impl BlockDevice for FaultyDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                if *self.fail_all_reads.lock().unwrap() {
                    return Err(IoError::OutOfBounds.into());
                }
                if *self.fail_read_gt_block.lock().unwrap() && buf.len() > self.inner.block_size() {
                    return Err(IoError::OutOfBounds.into());
                }
                self.inner.read(block_id, buf).await
            }
            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                if *self.fail_all_writes.lock().unwrap() {
                    return Err(IoError::OutOfBounds.into());
                }
                self.inner.write(block_id, buf).await
            }
            fn block_size(&self) -> usize {
                self.inner.block_size()
            }
            fn size_bytes(&self) -> Option<u64> {
                self.inner.size_bytes()
            }
            async fn sync(&self) -> Result<()> {
                Ok(())
            }
        }
        let data = Arc::new(Mutex::new(vec![0x11u8; 16 * 64]));
        let fail_ra = Arc::new(Mutex::new(false));
        let fail_r = Arc::new(Mutex::new(false));
        let fail_w = Arc::new(Mutex::new(false));
        let bb = BlockBuffer::<MockCpuOps>::with_cache_bytes(
            Box::new(FaultyDev {
                inner: MemBlkDev {
                    data: data.clone(),
                    block_size: 64,
                },
                fail_read_gt_block: fail_ra.clone(),
                fail_all_reads: fail_r.clone(),
                fail_all_writes: fail_w.clone(),
            }),
            4 * 64,
        );
        // Eviction caps cached entries at 4 blocks.
        let mut blk = [0u8; 64];
        for b in 0..8 {
            bb.read_at((b * 64) as u64, &mut blk).await.unwrap();
        }
        let (_, _, cached) = bb.cache_stats().await;
        assert!(cached <= 4);

        // Failed read caches nothing and subsequent healthy read succeeds.
        *fail_r.lock().unwrap() = true;
        assert!(bb.read_at(10 * 64, &mut blk).await.is_err());
        *fail_r.lock().unwrap() = false;

        // Read-ahead failure falls back cleanly to exact single-block read.
        *fail_ra.lock().unwrap() = true;
        bb.read_at(10 * 64, &mut blk).await.unwrap();
        assert_eq!(blk, [0x11u8; 64]);
        *fail_ra.lock().unwrap() = false;

        // Unaligned RMW updates cache coherently.
        bb.write_at(10 * 64 + 4, &[0xDE, 0xAD]).await.unwrap();
        let mut two = [0u8; 2];
        bb.read_at(10 * 64 + 4, &mut two).await.unwrap();
        assert_eq!(two, [0xDE, 0xAD]);

        // Failed write invalidates cached entry so next read reflects backing store.
        *fail_w.lock().unwrap() = true;
        assert!(bb.write_at(10 * 64, &[0xFF; 64]).await.is_err());
        *fail_w.lock().unwrap() = false;
        data.lock().unwrap()[10 * 64] = 0x42;
        bb.read_at(10 * 64, &mut blk).await.unwrap();
        assert_eq!(blk[0], 0x42);
    }

    #[tokio::test]
    async fn sub_block_256b_rmw_and_hit_fast_path_coherence() {
        struct CountingDev {
            inner: MemBlkDev,
            reads: Arc<Mutex<usize>>,
        }
        #[async_trait]
        impl BlockDevice for CountingDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                *self.reads.lock().unwrap() += 1;
                self.inner.read(block_id, buf).await
            }
            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                self.inner.write(block_id, buf).await
            }
            fn block_size(&self) -> usize {
                self.inner.block_size()
            }
            fn size_bytes(&self) -> Option<u64> {
                self.inner.size_bytes()
            }
            async fn sync(&self) -> Result<()> {
                Ok(())
            }
        }
        let block_size = 4096usize;
        // 18 blocks exceeds the 64 KiB (16-block) read-ahead window so blocks 16..18 stay uncached.
        let mut backing = vec![0u8; 18 * block_size];
        for slot in 0..(backing.len() / 256) {
            backing[slot * 256..(slot + 1) * 256].fill((slot & 0xFF) as u8);
        }
        let data = Arc::new(Mutex::new(backing));
        let reads = Arc::new(Mutex::new(0usize));
        let bb = BlockBuffer::<MockCpuOps>::new(Box::new(CountingDev {
            inner: MemBlkDev {
                data: data.clone(),
                block_size,
            },
            reads: reads.clone(),
        }));

        // Warm block 0 via a 256B inode read.
        let mut slot = [0u8; 256];
        bb.read_at(256, &mut slot).await.unwrap();
        assert_eq!(slot, [1u8; 256]);
        assert_eq!(*reads.lock().unwrap(), 1);

        // Sub-block 256B RMW writes inside cached block 0 + cross-block write across 0..=1.
        let patch_a = [0xA5u8; 256];
        let patch_b = [0x5Au8; 256];
        let patch_cross = [0xCCu8; 256];
        bb.write_at(256, &patch_a).await.unwrap();
        bb.write_at(3840, &patch_b).await.unwrap();
        bb.write_at(4096 - 128, &patch_cross).await.unwrap();
        assert_eq!(*reads.lock().unwrap(), 1);

        // Verify cache-hit fast path serves exact updated bytes and untouched neighbors.
        bb.read_at(0, &mut slot).await.unwrap();
        assert_eq!(slot, [0u8; 256]);
        bb.read_at(256, &mut slot).await.unwrap();
        assert_eq!(slot, patch_a);
        let mut tail = [0u8; 128];
        bb.read_at(3840, &mut tail).await.unwrap();
        assert_eq!(tail, [0x5Au8; 128]);
        bb.read_at(4096 - 128, &mut slot).await.unwrap();
        assert_eq!(slot, patch_cross);
        assert_eq!(*reads.lock().unwrap(), 1);

        // Backing store matches byte-for-byte; drop lock before awaiting below.
        {
            let raw = data.lock().unwrap();
            assert_eq!(&raw[256..512], &patch_a);
            assert_eq!(&raw[3840..3968], &[0x5Au8; 128]);
            assert_eq!(&raw[3968..4224], &patch_cross);
        }

        // Partial hit (blocks 0..16 prefetched by 64 KiB read-ahead, so 14..=15 hit and 16 misses)
        // counts accurately without double-count.
        let (hits_before, misses_before, _) = bb.cache_stats().await;
        let mut three = vec![0u8; 3 * block_size];
        bb.read_at(14 * block_size as u64, &mut three)
            .await
            .unwrap();
        let (hits_after, misses_after, _) = bb.cache_stats().await;
        assert_eq!(hits_after - hits_before, 2);
        assert_eq!(misses_after - misses_before, 1);
        assert_eq!(*reads.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn real_cpuops_masks_and_restores_irqs_on_every_mutex_op() {
        static DISABLE_CALLS: AtomicUsize = AtomicUsize::new(0);
        static RESTORE_CALLS: AtomicUsize = AtomicUsize::new(0);
        static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(1);
        static LAST_TOKEN: AtomicUsize = AtomicUsize::new(0);

        struct CountingCpu;

        impl CpuOps for CountingCpu {
            type InterruptFlags = usize;

            fn id() -> usize {
                0
            }

            fn halt() -> ! {
                loop {
                    core::hint::spin_loop();
                }
            }

            fn disable_interrupts() -> Self::InterruptFlags {
                DISABLE_CALLS.fetch_add(1, Ordering::Relaxed);
                NEXT_TOKEN.fetch_add(1, Ordering::Relaxed)
            }

            fn restore_interrupt_state(flags: Self::InterruptFlags) {
                assert!(
                    flags != 0,
                    "restore_interrupt_state must receive saved token"
                );
                LAST_TOKEN.store(flags, Ordering::Relaxed);
                RESTORE_CALLS.fetch_add(1, Ordering::Relaxed);
            }

            fn enable_interrupts() {}
        }

        let backing = Arc::new(Mutex::new(vec![0x33u8; 4 * 512]));
        let bb = BlockBuffer::<CountingCpu>::new(Box::new(MemBlkDev {
            data: backing,
            block_size: 512,
        }));

        // Cache miss read (fill_hits + insert_range), cache hit read (try_read_range),
        // and write-through write must all mask and restore IRQs symmetrically.
        let mut buf = [0u8; 512];
        let d0 = DISABLE_CALLS.load(Ordering::Relaxed);
        let r0 = RESTORE_CALLS.load(Ordering::Relaxed);
        bb.read_at(0, &mut buf).await.unwrap();
        let d1 = DISABLE_CALLS.load(Ordering::Relaxed);
        let r1 = RESTORE_CALLS.load(Ordering::Relaxed);
        assert!(d1 - d0 >= 2);
        assert_eq!(d1 - d0, r1 - r0);

        bb.read_at(0, &mut buf).await.unwrap();
        let d2 = DISABLE_CALLS.load(Ordering::Relaxed);
        let r2 = RESTORE_CALLS.load(Ordering::Relaxed);
        assert!(d2 - d1 >= 2);
        assert_eq!(d2 - d1, r2 - r1);

        bb.write_at(0, &[0x77u8; 512]).await.unwrap();
        let d3 = DISABLE_CALLS.load(Ordering::Relaxed);
        let r3 = RESTORE_CALLS.load(Ordering::Relaxed);
        assert!(d3 - d2 >= 2);
        assert_eq!(d3 - d2, r3 - r2);
        assert!(LAST_TOKEN.load(Ordering::Relaxed) != 0);
    }

    #[tokio::test]
    async fn concurrent_sub_block_rmw_preserves_all_patches() {
        struct YieldingDev {
            inner: MemBlkDev,
        }

        #[async_trait]
        impl BlockDevice for YieldingDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                self.inner.read(block_id, buf).await?;
                tokio::task::yield_now().await;
                Ok(())
            }

            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                tokio::task::yield_now().await;
                self.inner.write(block_id, buf).await
            }

            fn block_size(&self) -> usize {
                self.inner.block_size()
            }

            fn size_bytes(&self) -> Option<u64> {
                self.inner.size_bytes()
            }

            async fn sync(&self) -> Result<()> {
                Ok(())
            }
        }

        let backing = Arc::new(Mutex::new(vec![0u8; 4096]));
        let bb = BlockBuffer::<MockCpuOps>::with_cache_bytes(
            Box::new(YieldingDev {
                inner: MemBlkDev {
                    data: backing.clone(),
                    block_size: 4096,
                },
            }),
            4 * 4096,
        );

        let (r0, r1, r2, r3) = tokio::join!(
            bb.write_at(0, &[0xA1u8; 256]),
            bb.write_at(256, &[0xB2u8; 256]),
            bb.write_at(512, &[0xC3u8; 256]),
            bb.write_at(3840, &[0xD4u8; 256]),
        );
        r0.unwrap();
        r1.unwrap();
        r2.unwrap();
        r3.unwrap();

        let mut got = vec![0u8; 4096];
        bb.read_at(0, &mut got).await.unwrap();
        let disk = backing.lock().unwrap().clone();
        for buf in [&got, &disk] {
            assert_eq!(&buf[0..256], &[0xA1u8; 256]);
            assert_eq!(&buf[256..512], &[0xB2u8; 256]);
            assert_eq!(&buf[512..768], &[0xC3u8; 256]);
            assert!(buf[768..3840].iter().all(|&b| b == 0));
            assert_eq!(&buf[3840..4096], &[0xD4u8; 256]);
        }
    }

    #[tokio::test]
    async fn stale_generation_read_retries_instead_of_returning_stale_data() {
        use core::sync::atomic::AtomicBool;
        use tokio::sync::Notify;

        struct StaleOnceDev {
            inner: MemBlkDev,
            size_opt: Option<u64>,
            intercept_first_read: AtomicBool,
            entered: Arc<Notify>,
            release: Arc<Notify>,
        }

        #[async_trait]
        impl BlockDevice for StaleOnceDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                let mut snapshot = vec![0u8; buf.len()];
                self.inner.read(block_id, &mut snapshot).await?;
                if self.intercept_first_read.swap(false, Ordering::SeqCst) {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                buf.copy_from_slice(&snapshot);
                Ok(())
            }

            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                self.inner.write(block_id, buf).await
            }

            fn block_size(&self) -> usize {
                self.inner.block_size()
            }

            fn size_bytes(&self) -> Option<u64> {
                self.size_opt
            }

            async fn sync(&self) -> Result<()> {
                Ok(())
            }
        }

        for size_opt in [None, Some(8 * 4096)] {
            let backing = Arc::new(Mutex::new(vec![0xAAu8; 8 * 4096]));
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let bb = BlockBuffer::<MockCpuOps>::with_cache_bytes(
                Box::new(StaleOnceDev {
                    inner: MemBlkDev {
                        data: backing,
                        block_size: 4096,
                    },
                    size_opt,
                    intercept_first_read: AtomicBool::new(true),
                    entered: entered.clone(),
                    release: release.clone(),
                }),
                16 * 4096,
            );

            let reader = async {
                let mut out = [0u8; 4096];
                bb.read_at(0, &mut out).await.unwrap();
                out
            };
            let writer = async {
                entered.notified().await;
                bb.write_at(0, &[0xBBu8; 4096]).await.unwrap();
                release.notify_one();
            };

            let (got, ()) = tokio::join!(reader, writer);
            assert_eq!(got, [0xBBu8; 4096]);
        }
    }
}
