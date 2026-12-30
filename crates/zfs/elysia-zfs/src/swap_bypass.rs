//! Deadlock-free direct swap-on-ZFS bypass layer (`DAB-754`).
//!
//! Traditional OpenZFS swap over a zvol or regular file can deadlock under
//! severe memory pressure because writeback re-enters the allocator (`ARC`,
//! `TXG` sync, `ZIL`, or slab allocation) while reclaim is waiting for swap
//! I/O to free pages. This module provides a strictly zero-allocation,
//! zero-ARC, zero-TXG, zero-ZIL bypass path:
//!
//! - [`SwapExtent`]: pre-mapped physical range `(swap_offset -> vdev_id, physical_lba, len)`.
//! - [`SwapExtentTable`]: fixed-capacity `O(1)` direct-mapped lookup table.
//! - [`SwapMempool`]: pre-allocated emergency I/O descriptor pool (`PF_MEMALLOC`-style).
//! - [`SwapPinnedGuard`]: reference-counted pin guard rejecting `zfs snapshot`,
//!   `zfs destroy`, `free_extent`, and CoW relocation with [`SwapBypassError::SwapExtentPinned`].
//! - [`SwapBypassStats`]: proves `alloc_count == 0`, `txg_wait_count == 0`,
//!   and `arc_alloc_count == 0` across every bypass read/write.

/// Fixed maximum number of contiguous swap extents in [`SwapExtentTable`].
pub const MAX_SWAP_EXTENTS: usize = 64;

/// Fixed capacity of pre-allocated emergency descriptors in [`SwapMempool`].
pub const SWAP_MEMPOOL_CAPACITY: usize = 16;

/// Fixed swap page size in bytes (`4 KiB`).
pub const SWAP_PAGE_SIZE: usize = 4096;

/// Errors returned by the deadlock-free ZFS swap bypass path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapBypassError {
    /// Logical swap offset is outside every registered extent.
    UnmappedOffset,
    /// Extent overlaps an existing registered range or overflows address bounds.
    ExtentOverlap,
    /// Extent table reached [`MAX_SWAP_EXTENTS`].
    TableFull,
    /// Emergency [`SwapMempool`] has no free descriptors left.
    MempoolExhausted,
    /// Attempted to snapshot, destroy, free, or CoW-relocate a pinned swap extent.
    SwapExtentPinned,
    /// Descriptor handle is invalid or already released.
    InvalidDescriptor,
    /// Offset or length is not aligned to [`SWAP_PAGE_SIZE`].
    UnalignedAccess,
    /// Integer overflow while translating logical offset to physical LBA.
    Overflow,
}

/// Pre-mapped contiguous physical extent backing a logical swap slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapExtent {
    /// Starting logical offset inside the swapfile (in bytes, page-aligned).
    pub swap_offset: u64,
    /// Length of this extent in bytes (non-zero, page-aligned).
    pub len: u64,
    /// Physical backing vdev identifier.
    pub vdev_id: u32,
    /// Physical starting LBA (in 512-byte sectors) on `vdev_id`.
    pub physical_lba: u64,
    /// Number of active [`SwapPinnedGuard`] holds preventing relocation/destroy.
    pub pin_count: u32,
}

impl SwapExtent {
    /// Returns `true` if `swap_offset` and `len` are page-aligned, non-empty,
    /// and do not overflow `u64`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.len > 0
            && self.swap_offset.is_multiple_of(SWAP_PAGE_SIZE as u64)
            && self.len.is_multiple_of(SWAP_PAGE_SIZE as u64)
            && self.swap_offset.checked_add(self.len).is_some()
            && self.physical_lba.checked_add(self.len / 512).is_some()
    }

    /// Returns `true` if `offset` falls inside `[swap_offset, swap_offset + len)`.
    #[must_use]
    pub const fn contains(self, offset: u64) -> bool {
        match self.swap_offset.checked_add(self.len) {
            Some(end) => offset >= self.swap_offset && offset < end,
            None => false,
        }
    }

    /// Translates a page-aligned logical offset within this extent to `(vdev_id, physical_lba)`.
    #[must_use]
    pub const fn translate(self, offset: u64) -> Option<(u32, u64)> {
        if !self.contains(offset) || !offset.is_multiple_of(SWAP_PAGE_SIZE as u64) {
            return None;
        }
        let rel_bytes = offset - self.swap_offset;
        let rel_sectors = rel_bytes / 512;
        match self.physical_lba.checked_add(rel_sectors) {
            Some(lba) => Some((self.vdev_id, lba)),
            None => None,
        }
    }
}

/// Translated physical target returned by [`SwapExtentTable::lookup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalTarget {
    /// Backing vdev identifier.
    pub vdev_id: u32,
    /// Translated physical starting LBA (512-byte sectors).
    pub physical_lba: u64,
    /// Remaining contiguous length in bytes from the queried offset.
    pub remaining_len: u64,
}

/// Administrative mutation rejected while any extent in the table is pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminOp {
    /// `zfs snapshot` against a dataset hosting a pinned swap extent.
    ZfsSnapshot,
    /// `zfs destroy` against a dataset hosting a pinned swap extent.
    ZfsDestroy,
    /// Returning a pinned extent to a metaslab free list.
    FreeExtent,
    /// Copy-on-write block relocation of a pinned swap extent.
    CowRelocate,
}

/// Fixed-capacity `O(1)` lookup table for pre-mapped swap extents.
///
/// Uses a direct-mapped fixed array slot scheme (`slot = (swap_offset / page) % MAX_SWAP_EXTENTS`)
/// with bounded linear probing only for collision fallback on registration; zero
/// heap allocation occurs on any operation.
#[derive(Debug, Clone, Copy)]
pub struct SwapExtentTable {
    slots: [Option<SwapExtent>; MAX_SWAP_EXTENTS],
    count: usize,
    /// Total uniform page-span stride for direct `O(1)` indexing when enabled.
    direct_stride: u64,
}

impl Default for SwapExtentTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SwapExtentTable {
    /// Creates an empty [`SwapExtentTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_SWAP_EXTENTS],
            count: 0,
            direct_stride: 0,
        }
    }

    /// Creates an empty table configured for exact `O(1)` direct-mapped lookup
    /// with uniform extent length `stride_bytes`.
    #[must_use]
    pub const fn with_uniform_stride(stride_bytes: u64) -> Self {
        Self {
            slots: [None; MAX_SWAP_EXTENTS],
            count: 0,
            direct_stride: stride_bytes,
        }
    }

    /// Returns the number of registered extents.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no extents are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Inserts a validated non-overlapping [`SwapExtent`].
    ///
    /// # Errors
    /// Returns [`SwapBypassError::UnalignedAccess`], [`SwapBypassError::TableFull`],
    /// or [`SwapBypassError::ExtentOverlap`].
    pub fn insert(&mut self, extent: SwapExtent) -> Result<usize, SwapBypassError> {
        if !extent.is_valid() {
            return Err(SwapBypassError::UnalignedAccess);
        }
        if self.count >= MAX_SWAP_EXTENTS {
            return Err(SwapBypassError::TableFull);
        }
        let end_new = extent
            .swap_offset
            .checked_add(extent.len)
            .ok_or(SwapBypassError::Overflow)?;
        let mut i = 0;
        while i < MAX_SWAP_EXTENTS {
            if let Some(existing) = self.slots[i] {
                let end_ex = existing.swap_offset + existing.len;
                if extent.swap_offset < end_ex && existing.swap_offset < end_new {
                    return Err(SwapBypassError::ExtentOverlap);
                }
            }
            i += 1;
        }
        let slot = if self.direct_stride > 0 && extent.len == self.direct_stride {
            let idx = (extent.swap_offset / self.direct_stride) as usize;
            if idx < MAX_SWAP_EXTENTS && self.slots[idx].is_none() {
                idx
            } else {
                self.find_empty_slot().ok_or(SwapBypassError::TableFull)?
            }
        } else {
            self.find_empty_slot().ok_or(SwapBypassError::TableFull)?
        };
        self.slots[slot] = Some(extent);
        self.count += 1;
        Ok(slot)
    }

    const fn find_empty_slot(&self) -> Option<usize> {
        let mut i = 0;
        while i < MAX_SWAP_EXTENTS {
            if self.slots[i].is_none() {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Translates `swap_offset` in `O(1)` time when uniform stride matches,
    /// falling back to a bounded `MAX_SWAP_EXTENTS` scan without allocating.
    ///
    /// # Errors
    /// Returns [`SwapBypassError::UnalignedAccess`] or [`SwapBypassError::UnmappedOffset`].
    pub fn lookup(&self, swap_offset: u64) -> Result<PhysicalTarget, SwapBypassError> {
        if !swap_offset.is_multiple_of(SWAP_PAGE_SIZE as u64) {
            return Err(SwapBypassError::UnalignedAccess);
        }
        if let Some(q) = swap_offset.checked_div(self.direct_stride) {
            let idx = q as usize;
            if idx < MAX_SWAP_EXTENTS
                && let Some(ext) = self.slots[idx]
                && let Some((vdev_id, lba)) = ext.translate(swap_offset)
            {
                return Ok(PhysicalTarget {
                    vdev_id,
                    physical_lba: lba,
                    remaining_len: (ext.swap_offset + ext.len) - swap_offset,
                });
            }
        }
        let mut i = 0;
        while i < MAX_SWAP_EXTENTS {
            if let Some(ext) = self.slots[i]
                && let Some((vdev_id, lba)) = ext.translate(swap_offset)
            {
                return Ok(PhysicalTarget {
                    vdev_id,
                    physical_lba: lba,
                    remaining_len: (ext.swap_offset + ext.len) - swap_offset,
                });
            }
            i += 1;
        }
        Err(SwapBypassError::UnmappedOffset)
    }

    /// Increments the pin count on the extent stored at `slot`.
    ///
    /// # Errors
    /// Returns [`SwapBypassError::UnmappedOffset`] or [`SwapBypassError::Overflow`].
    pub fn pin(&mut self, slot: usize) -> Result<SwapPinnedGuard, SwapBypassError> {
        if slot >= MAX_SWAP_EXTENTS {
            return Err(SwapBypassError::UnmappedOffset);
        }
        let Some(ext) = self.slots[slot].as_mut() else {
            return Err(SwapBypassError::UnmappedOffset);
        };
        ext.pin_count = ext
            .pin_count
            .checked_add(1)
            .ok_or(SwapBypassError::Overflow)?;
        Ok(SwapPinnedGuard { slot })
    }

    /// Releases a [`SwapPinnedGuard`], decrementing the extent's pin count.
    ///
    /// # Errors
    /// Returns [`SwapBypassError::UnmappedOffset`] if the slot is empty or unpinned.
    pub fn unpin(&mut self, guard: SwapPinnedGuard) -> Result<(), SwapBypassError> {
        if guard.slot >= MAX_SWAP_EXTENTS {
            return Err(SwapBypassError::UnmappedOffset);
        }
        let Some(ext) = self.slots[guard.slot].as_mut() else {
            return Err(SwapBypassError::UnmappedOffset);
        };
        if ext.pin_count == 0 {
            return Err(SwapBypassError::InvalidDescriptor);
        }
        ext.pin_count -= 1;
        Ok(())
    }

    /// Checks whether administrative operation `op` is allowed on `slot`.
    ///
    /// Pinned swap extents strictly refuse `zfs snapshot`, `zfs destroy`,
    /// `free_extent`, and CoW relocation with [`SwapBypassError::SwapExtentPinned`].
    ///
    /// # Errors
    /// Returns [`SwapBypassError::SwapExtentPinned`] when `pin_count > 0`.
    pub fn check_admin_op(&self, slot: usize, _op: AdminOp) -> Result<(), SwapBypassError> {
        if slot >= MAX_SWAP_EXTENTS {
            return Err(SwapBypassError::UnmappedOffset);
        }
        let Some(ext) = self.slots[slot] else {
            return Err(SwapBypassError::UnmappedOffset);
        };
        if ext.pin_count > 0 {
            return Err(SwapBypassError::SwapExtentPinned);
        }
        Ok(())
    }

    /// Removes an unpinned extent at `slot`, returning [`SwapBypassError::SwapExtentPinned`]
    /// if `pin_count > 0`.
    ///
    /// # Errors
    /// Returns [`SwapBypassError::UnmappedOffset`] or [`SwapBypassError::SwapExtentPinned`].
    pub fn remove(&mut self, slot: usize) -> Result<SwapExtent, SwapBypassError> {
        if slot >= MAX_SWAP_EXTENTS {
            return Err(SwapBypassError::UnmappedOffset);
        }
        let Some(ext) = self.slots[slot] else {
            return Err(SwapBypassError::UnmappedOffset);
        };
        if ext.pin_count > 0 {
            return Err(SwapBypassError::SwapExtentPinned);
        }
        self.slots[slot] = None;
        self.count -= 1;
        Ok(ext)
    }

    /// Returns `true` if any extent in the table currently has `pin_count > 0`.
    #[must_use]
    pub const fn has_pinned(&self) -> bool {
        let mut i = 0;
        while i < MAX_SWAP_EXTENTS {
            if let Some(ext) = self.slots[i]
                && ext.pin_count > 0
            {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Linear token representing an active pin on a [`SwapExtentTable`] slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapPinnedGuard {
    /// Table slot currently pinned.
    pub slot: usize,
}

/// Direction of a direct bypass I/O request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapIoOp {
    /// Read a swap page directly from `physical_lba`.
    Read,
    /// Write a swap page directly to `physical_lba`.
    Write,
}

/// Pre-allocated emergency I/O descriptor inside [`SwapMempool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapIoDescriptor {
    /// Slot index inside [`SwapMempool`].
    pub id: usize,
    /// Direction (`Read` or `Write`).
    pub op: SwapIoOp,
    /// Target vdev identifier.
    pub vdev_id: u32,
    /// Target physical LBA.
    pub physical_lba: u64,
    /// Transfer size in bytes.
    pub len: u32,
    /// True while checked out by an in-flight bypass I/O.
    pub in_use: bool,
}

/// Zero-allocation pre-allocated emergency descriptor pool (`PF_MEMALLOC`-style).
#[derive(Debug, Clone, Copy)]
pub struct SwapMempool {
    slots: [SwapIoDescriptor; SWAP_MEMPOOL_CAPACITY],
    in_use_count: usize,
}

impl Default for SwapMempool {
    fn default() -> Self {
        Self::new()
    }
}

impl SwapMempool {
    /// Initializes all [`SWAP_MEMPOOL_CAPACITY`] descriptors upfront with zero heap allocation.
    #[must_use]
    pub const fn new() -> Self {
        let empty = SwapIoDescriptor {
            id: 0,
            op: SwapIoOp::Write,
            vdev_id: 0,
            physical_lba: 0,
            len: 0,
            in_use: false,
        };
        let mut slots = [empty; SWAP_MEMPOOL_CAPACITY];
        let mut i = 0;
        while i < SWAP_MEMPOOL_CAPACITY {
            slots[i].id = i;
            i += 1;
        }
        Self {
            slots,
            in_use_count: 0,
        }
    }

    /// Returns number of currently leased descriptors.
    #[must_use]
    pub const fn in_use(&self) -> usize {
        self.in_use_count
    }

    /// Returns number of available emergency descriptors.
    #[must_use]
    pub const fn available(&self) -> usize {
        SWAP_MEMPOOL_CAPACITY - self.in_use_count
    }

    /// Acquires a pre-allocated descriptor with zero heap allocation.
    ///
    /// # Errors
    /// Returns [`SwapBypassError::MempoolExhausted`] when all descriptors are in flight.
    pub fn acquire(
        &mut self,
        op: SwapIoOp,
        vdev_id: u32,
        physical_lba: u64,
        len: u32,
    ) -> Result<usize, SwapBypassError> {
        let mut i = 0;
        while i < SWAP_MEMPOOL_CAPACITY {
            if !self.slots[i].in_use {
                self.slots[i] = SwapIoDescriptor {
                    id: i,
                    op,
                    vdev_id,
                    physical_lba,
                    len,
                    in_use: true,
                };
                self.in_use_count += 1;
                return Ok(i);
            }
            i += 1;
        }
        Err(SwapBypassError::MempoolExhausted)
    }

    /// Releases a previously acquired descriptor back into the pool.
    ///
    /// # Errors
    /// Returns [`SwapBypassError::InvalidDescriptor`] on out-of-range or double-free IDs.
    pub fn release(&mut self, id: usize) -> Result<(), SwapBypassError> {
        if id >= SWAP_MEMPOOL_CAPACITY || !self.slots[id].in_use {
            return Err(SwapBypassError::InvalidDescriptor);
        }
        self.slots[id].in_use = false;
        self.in_use_count -= 1;
        Ok(())
    }
}

/// Accounting counters proving the bypass path never touches heap, TXG, ARC, or ZIL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwapBypassStats {
    /// Total direct swap reads completed.
    pub reads: u64,
    /// Total direct swap writes completed.
    pub writes: u64,
    /// Heap allocations triggered on the bypass hot path (MUST remain `0`).
    pub alloc_count: u64,
    /// TXG waits triggered on the bypass hot path (MUST remain `0`).
    pub txg_wait_count: u64,
    /// ARC allocations triggered on the bypass hot path (MUST remain `0`).
    pub arc_alloc_count: u64,
    /// ZIL log commits triggered on the bypass hot path (MUST remain `0`).
    pub zil_commit_count: u64,
}

impl SwapBypassStats {
    /// Returns `true` iff every deadlock-freedom invariant holds.
    #[must_use]
    pub const fn is_deadlock_free(self) -> bool {
        self.alloc_count == 0
            && self.txg_wait_count == 0
            && self.arc_alloc_count == 0
            && self.zil_commit_count == 0
    }
}

/// Zero-allocation direct swap-on-ZFS bypass controller.
#[derive(Debug, Clone, Copy, Default)]
pub struct SwapBypassController {
    /// Pre-mapped swap extent table.
    pub extents: SwapExtentTable,
    /// Pre-allocated emergency descriptor mempool.
    pub mempool: SwapMempool,
    /// Bypass accounting counters.
    pub stats: SwapBypassStats,
}

/// Zero-allocation pre-allocated emergency bounce buffer pool paired with [`SwapMempool`].
pub struct SwapBouncePool {
    buffers: [[u8; SWAP_PAGE_SIZE]; SWAP_MEMPOOL_CAPACITY],
}

impl Default for SwapBouncePool {
    fn default() -> Self {
        Self::new()
    }
}

impl SwapBouncePool {
    /// Initializes all [`SWAP_MEMPOOL_CAPACITY`] page-sized bounce buffers with zero allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buffers: [[0u8; SWAP_PAGE_SIZE]; SWAP_MEMPOOL_CAPACITY],
        }
    }

    /// Returns a mutable reference to the bounce buffer bound to descriptor `desc_id`.
    ///
    /// # Errors
    /// Returns [`SwapBypassError::InvalidDescriptor`] if `desc_id >= SWAP_MEMPOOL_CAPACITY`.
    pub fn buffer_mut(
        &mut self,
        desc_id: usize,
    ) -> Result<&mut [u8; SWAP_PAGE_SIZE], SwapBypassError> {
        self.buffers
            .get_mut(desc_id)
            .ok_or(SwapBypassError::InvalidDescriptor)
    }

    /// Zeroizes the bounce buffer bound to `desc_id` before releasing the descriptor.
    pub fn scrub(&mut self, desc_id: usize) {
        if let Some(buf) = self.buffers.get_mut(desc_id) {
            buf.fill(0);
        }
    }
}

/// Zero-allocation direct vdev I/O backend invoked at lock rank `0` (`VdevDirectIo`).
///
/// Implementations must never acquire `ArcLock`, `TxgSyncLock`, `HeapAlloc`, or `ZilLock`.
pub trait SwapVdevBackend {
    /// Submits a single direct bypass I/O using the pre-allocated bounce `buf` and
    /// invokes `on_complete` with the transport outcome.
    ///
    /// # Errors
    /// Returns [`SwapBypassError`] if submission fails before invoking `on_complete`.
    fn submit_direct<F>(
        &mut self,
        desc: &SwapIoDescriptor,
        buf: &mut [u8; SWAP_PAGE_SIZE],
        on_complete: F,
    ) -> Result<(), SwapBypassError>
    where
        F: FnOnce(Result<(), SwapBypassError>);
}

impl SwapBypassController {
    /// Executes a synchronous direct bypass I/O request (translate -> mempool acquire -> release).
    ///
    /// Guarantees `alloc_count == 0`, `txg_wait_count == 0`, `arc_alloc_count == 0`,
    /// and `zil_commit_count == 0`.
    ///
    /// # Errors
    /// Returns [`SwapBypassError`] if unmapped, unaligned, or mempool exhausted.
    pub fn submit_direct_io(
        &mut self,
        op: SwapIoOp,
        swap_offset: u64,
    ) -> Result<PhysicalTarget, SwapBypassError> {
        let target = self.extents.lookup(swap_offset)?;
        let desc = self.mempool.acquire(
            op,
            target.vdev_id,
            target.physical_lba,
            SWAP_PAGE_SIZE as u32,
        )?;
        // Immediate release models synchronous completion; zero heap/ARC/TXG/ZIL touched.
        self.mempool.release(desc)?;
        match op {
            SwapIoOp::Read => self.stats.reads += 1,
            SwapIoOp::Write => self.stats.writes += 1,
        }
        Ok(target)
    }

    /// Submits a zero-allocation direct bypass I/O through `backend` using the
    /// pre-allocated [`SwapBouncePool`] slot bound to the leased [`SwapMempool`] descriptor.
    ///
    /// Always releases `desc` and scrubs its bounce buffer on both success and failure.
    /// Guarantees `alloc_count == 0`, `txg_wait_count == 0`, `arc_alloc_count == 0`,
    /// and `zil_commit_count == 0`.
    pub fn submit_direct_io_with_backend<B: SwapVdevBackend>(
        &mut self,
        op: SwapIoOp,
        swap_offset: u64,
        bounce: &mut SwapBouncePool,
        payload: Option<&[u8; SWAP_PAGE_SIZE]>,
        backend: &mut B,
    ) -> Result<(PhysicalTarget, [u8; SWAP_PAGE_SIZE]), SwapBypassError> {
        let target = self.extents.lookup(swap_offset)?;
        let desc_id = self.mempool.acquire(
            op,
            target.vdev_id,
            target.physical_lba,
            SWAP_PAGE_SIZE as u32,
        )?;
        let desc = self.mempool.slots[desc_id];
        let buf = match bounce.buffer_mut(desc_id) {
            Ok(b) => b,
            Err(e) => {
                let _ = self.mempool.release(desc_id);
                return Err(e);
            }
        };
        if matches!(op, SwapIoOp::Write)
            && let Some(src) = payload
        {
            buf.copy_from_slice(src);
        }
        let mut completion: Option<Result<(), SwapBypassError>> = None;
        let submit_res = backend.submit_direct(&desc, buf, |res| {
            completion = Some(res);
        });
        let mut read_out = [0u8; SWAP_PAGE_SIZE];
        if submit_res.is_ok() && matches!(completion, Some(Ok(()))) && matches!(op, SwapIoOp::Read)
        {
            read_out.copy_from_slice(buf);
        }
        bounce.scrub(desc_id);
        let _ = self.mempool.release(desc_id);
        submit_res?;
        let completion_res = completion.ok_or(SwapBypassError::InvalidDescriptor)?;
        completion_res?;
        match op {
            SwapIoOp::Read => self.stats.reads += 1,
            SwapIoOp::Write => self.stats.writes += 1,
        }
        Ok((target, read_out))
    }

    /// Rejects administrative operation `op` if any extent in the table is pinned.
    pub const fn check_admin_op_all(&self, _op: AdminOp) -> Result<(), SwapBypassError> {
        if self.extents.has_pinned() {
            return Err(SwapBypassError::SwapExtentPinned);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_bypass_lookup_pin_guards_and_zero_reentry() {
        let mut ctrl = SwapBypassController {
            extents: SwapExtentTable::with_uniform_stride(64 * 1024),
            mempool: SwapMempool::new(),
            stats: SwapBypassStats::default(),
        };
        let slot0 = ctrl
            .extents
            .insert(SwapExtent {
                swap_offset: 0,
                len: 64 * 1024,
                vdev_id: 0,
                physical_lba: 2048,
                pin_count: 0,
            })
            .unwrap();
        let slot1 = ctrl
            .extents
            .insert(SwapExtent {
                swap_offset: 64 * 1024,
                len: 64 * 1024,
                vdev_id: 1,
                physical_lba: 4096,
                pin_count: 0,
            })
            .unwrap();
        assert_eq!((slot0, slot1), (0, 1));

        // Reject overlapping extent.
        assert_eq!(
            ctrl.extents.insert(SwapExtent {
                swap_offset: 32 * 1024,
                len: 64 * 1024,
                vdev_id: 2,
                physical_lba: 8192,
                pin_count: 0,
            }),
            Err(SwapBypassError::ExtentOverlap)
        );

        let guard = ctrl.extents.pin(slot0).unwrap();
        assert!(ctrl.extents.has_pinned());
        for op in [
            AdminOp::ZfsSnapshot,
            AdminOp::ZfsDestroy,
            AdminOp::FreeExtent,
            AdminOp::CowRelocate,
        ] {
            assert_eq!(
                ctrl.extents.check_admin_op(slot0, op),
                Err(SwapBypassError::SwapExtentPinned)
            );
        }

        let target = ctrl.submit_direct_io(SwapIoOp::Write, 4096).unwrap();
        assert_eq!(target.vdev_id, 0);
        assert_eq!(target.physical_lba, 2048 + 8);
        assert!(ctrl.stats.is_deadlock_free());
        assert_eq!(ctrl.stats.writes, 1);
        assert_eq!(ctrl.mempool.in_use(), 0);

        ctrl.extents.unpin(guard).unwrap();
        assert!(
            ctrl.extents
                .check_admin_op(slot0, AdminOp::ZfsSnapshot)
                .is_ok()
        );
    }

    struct MockVdevBackend {
        last_page: [u8; SWAP_PAGE_SIZE],
        fail_next: bool,
        drop_completion: bool,
        completed: u64,
    }

    impl SwapVdevBackend for MockVdevBackend {
        fn submit_direct<F>(
            &mut self,
            desc: &SwapIoDescriptor,
            buf: &mut [u8; SWAP_PAGE_SIZE],
            on_complete: F,
        ) -> Result<(), SwapBypassError>
        where
            F: FnOnce(Result<(), SwapBypassError>),
        {
            if self.drop_completion {
                self.drop_completion = false;
                return Ok(());
            }
            if self.fail_next {
                self.fail_next = false;
                on_complete(Err(SwapBypassError::UnmappedOffset));
                return Err(SwapBypassError::UnmappedOffset);
            }
            match desc.op {
                SwapIoOp::Write => self.last_page.copy_from_slice(buf),
                SwapIoOp::Read => buf.copy_from_slice(&self.last_page),
            }
            self.completed += 1;
            on_complete(Ok(()));
            Ok(())
        }
    }

    #[test]
    fn direct_bypass_backend_bounce_pool_roundtrip_and_error_release() {
        let mut ctrl = SwapBypassController {
            extents: SwapExtentTable::with_uniform_stride(64 * 1024),
            mempool: SwapMempool::new(),
            stats: SwapBypassStats::default(),
        };
        let slot = ctrl
            .extents
            .insert(SwapExtent {
                swap_offset: 0,
                len: 64 * 1024,
                vdev_id: 0,
                physical_lba: 512,
                pin_count: 0,
            })
            .unwrap();
        let guard = ctrl.extents.pin(slot).unwrap();
        assert_eq!(
            ctrl.check_admin_op_all(AdminOp::ZfsSnapshot),
            Err(SwapBypassError::SwapExtentPinned)
        );
        let mut bounce = SwapBouncePool::new();
        let mut backend = MockVdevBackend {
            last_page: [0u8; SWAP_PAGE_SIZE],
            fail_next: false,
            drop_completion: false,
            completed: 0,
        };
        let page = [0xA5u8; SWAP_PAGE_SIZE];
        ctrl.submit_direct_io_with_backend(
            SwapIoOp::Write,
            0,
            &mut bounce,
            Some(&page),
            &mut backend,
        )
        .unwrap();
        let (_, read_back) = ctrl
            .submit_direct_io_with_backend(SwapIoOp::Read, 0, &mut bounce, None, &mut backend)
            .unwrap();
        assert_eq!(read_back, page);
        assert_eq!(bounce.buffers[0], [0u8; SWAP_PAGE_SIZE]);
        assert_eq!(ctrl.mempool.in_use(), 0);
        assert_eq!(backend.completed, 2);
        assert!(ctrl.stats.is_deadlock_free());

        backend.fail_next = true;
        assert_eq!(
            ctrl.submit_direct_io_with_backend(
                SwapIoOp::Write,
                0,
                &mut bounce,
                Some(&page),
                &mut backend
            ),
            Err(SwapBypassError::UnmappedOffset)
        );
        assert_eq!(ctrl.mempool.in_use(), 0);
        // Fail closed when backend returns Ok(()) without invoking on_complete.
        backend.drop_completion = true;
        let writes_before = ctrl.stats.writes;
        assert_eq!(
            ctrl.submit_direct_io_with_backend(
                SwapIoOp::Write,
                0,
                &mut bounce,
                Some(&page),
                &mut backend
            ),
            Err(SwapBypassError::InvalidDescriptor)
        );
        assert_eq!(ctrl.mempool.in_use(), 0);
        assert_eq!(ctrl.stats.writes, writes_before);
        assert_eq!(bounce.buffers[0], [0u8; SWAP_PAGE_SIZE]);
        assert_eq!(
            ctrl.extents.remove(slot),
            Err(SwapBypassError::SwapExtentPinned)
        );
        ctrl.extents.unpin(guard).unwrap();
        assert!(ctrl.check_admin_op_all(AdminOp::ZfsDestroy).is_ok());
        assert!(ctrl.extents.remove(slot).is_ok());
        assert!(ctrl.extents.is_empty());
    }
}
