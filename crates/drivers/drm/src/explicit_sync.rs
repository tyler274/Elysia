//! `dma-buf` explicit sync fence export/import and `drm_syncobj` timeline transfer (`DAB-256`).
//!
//! Models Linux `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` and `DMA_BUF_IOCTL_IMPORT_SYNC_FILE`
//! semantics consumed by DXVK, VKD3D-Proton, Gamescope, and Wayland explicit sync.

#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use crate::syncobj::{SyncobjError, TimelineSyncobj};

/// `DMA_BUF_SYNC_READ` flag for `export_sync_file` / `import_sync_file`.
pub const DMA_BUF_SYNC_FILE_READ: u32 = 1 << 0;
/// `DMA_BUF_SYNC_WRITE` flag for `export_sync_file` / `import_sync_file`.
pub const DMA_BUF_SYNC_FILE_WRITE: u32 = 1 << 1;
/// Combined read+write explicit sync flag mask.
pub const DMA_BUF_SYNC_FILE_RW: u32 = DMA_BUF_SYNC_FILE_READ | DMA_BUF_SYNC_FILE_WRITE;

/// Linux UAPI `struct dma_buf_export_sync_file` (8 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufExportSyncFile {
    /// `DMA_BUF_SYNC_READ`, `DMA_BUF_SYNC_WRITE`, or both.
    pub flags: u32,
    /// Output `sync_file` descriptor.
    pub fd: i32,
}

/// Linux UAPI `struct dma_buf_import_sync_file` (8 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufImportSyncFile {
    /// `DMA_BUF_SYNC_READ`, `DMA_BUF_SYNC_WRITE`, or both.
    pub flags: u32,
    /// Input `sync_file` descriptor.
    pub fd: i32,
}

const _: () = {
    assert!(size_of::<DmaBufExportSyncFile>() == 8);
    assert!(align_of::<DmaBufExportSyncFile>() == 4);
    assert!(size_of::<DmaBufImportSyncFile>() == 8);
    assert!(align_of::<DmaBufImportSyncFile>() == 4);
};

/// Errors returned by explicit-sync fence export/import and transfer helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExplicitSyncError {
    /// Flags are `0` or contain bits outside [`DMA_BUF_SYNC_FILE_RW`].
    InvalidFlags,
    /// Shared read-fence slot table is full.
    TableFull,
    /// Underlying `drm_syncobj` operation failed.
    Syncobj(SyncobjError),
}

/// Validates `DMA_BUF_IOCTL_{EXPORT,IMPORT}_SYNC_FILE` flags.
#[inline]
pub const fn validate_sync_file_flags(flags: u32) -> Result<(), ExplicitSyncError> {
    if flags == 0 || (flags & !DMA_BUF_SYNC_FILE_RW) != 0 {
        return Err(ExplicitSyncError::InvalidFlags);
    }
    Ok(())
}

/// Explicit synchronization fence snapshot bound to a timeline point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncFence {
    /// Monotonic fence object identifier (`0` = already-signaled null fence).
    pub id: u64,
    /// Timeline sequence point carried by this fence.
    pub timeline_point: u64,
    /// `true` once the fence has signaled.
    pub signaled: bool,
}

impl SyncFence {
    /// Returns an already-signaled empty fence.
    #[must_use]
    pub const fn signaled_none() -> Self {
        Self {
            id: 0,
            timeline_point: 0,
            signaled: true,
        }
    }
}

/// Pure-safe `dma_resv` explicit-sync slot storing a monotonic exclusive write
/// fence and bounded shared read fences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaResvSlot<const MAX_SHARED: usize> {
    exclusive_write: SyncFence,
    shared_reads: [Option<SyncFence>; MAX_SHARED],
}

impl<const MAX_SHARED: usize> Default for DmaResvSlot<MAX_SHARED> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SHARED: usize> DmaResvSlot<MAX_SHARED> {
    /// Creates an idle `dma_resv` slot with no pending fences.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            exclusive_write: SyncFence::signaled_none(),
            shared_reads: [None; MAX_SHARED],
        }
    }

    /// Returns the current exclusive write fence.
    #[must_use]
    pub const fn exclusive_write(&self) -> SyncFence {
        self.exclusive_write
    }

    /// Exports a `sync_file` fence snapshot per `flags` (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE`).
    ///
    /// Matches Linux `dma_buf_export_sync_file`:
    /// - `DMA_BUF_SYNC_WRITE` / `RW` exports both the exclusive write fence and pending
    ///   shared read fences (write-after-read and write-after-write safety).
    /// - `DMA_BUF_SYNC_READ` exports only the exclusive write fence (read-after-write safety).
    pub fn export_sync_file(&self, flags: u32) -> Result<SyncFence, ExplicitSyncError> {
        validate_sync_file_flags(flags)?;
        let mut best = self.exclusive_write;
        if (flags & DMA_BUF_SYNC_FILE_WRITE) != 0 {
            for f in self.shared_reads.iter().flatten() {
                if f.timeline_point > best.timeline_point
                    || (f.timeline_point == best.timeline_point && !f.signaled)
                {
                    best = *f;
                }
            }
        }
        Ok(best)
    }

    /// Imports a `sync_file` fence per `flags` (`DMA_BUF_IOCTL_IMPORT_SYNC_FILE`),
    /// guaranteeing the exclusive write fence point never regresses and leaving
    /// `exclusive_write` untouched if the shared read table is full.
    pub fn import_sync_file(
        &mut self,
        flags: u32,
        fence: SyncFence,
    ) -> Result<(), ExplicitSyncError> {
        validate_sync_file_flags(flags)?;
        let read_slot = if (flags & DMA_BUF_SYNC_FILE_READ) != 0 {
            Some(
                self.shared_reads
                    .iter_mut()
                    .find(|s| s.is_none())
                    .ok_or(ExplicitSyncError::TableFull)?,
            )
        } else {
            None
        };
        if (flags & DMA_BUF_SYNC_FILE_WRITE) != 0
            && (fence.timeline_point > self.exclusive_write.timeline_point
                || (fence.timeline_point == self.exclusive_write.timeline_point && !fence.signaled))
        {
            self.exclusive_write = fence;
        }
        if let Some(slot) = read_slot {
            *slot = Some(fence);
        }
        Ok(())
    }

    /// Retires signaled shared read fences to free table slots.
    pub fn gc_signaled_reads(&mut self, signaled_up_to: u64) {
        for slot in &mut self.shared_reads {
            if let Some(f) = slot
                && (f.signaled || f.timeline_point <= signaled_up_to)
            {
                *slot = None;
            }
        }
        if self.exclusive_write.timeline_point <= signaled_up_to {
            self.exclusive_write.signaled = true;
        }
    }
}

/// Transfers a timeline point between `src` and `dst` via `DRM_IOCTL_SYNCOBJ_TRANSFER`,
/// imports the resulting fence into `resv`, and exports a snapshot fence for
/// DXVK / VKD3D-Proton / Wayland explicit sync presentation.
pub fn syncobj_transfer_with_export<const E: usize, const S: usize>(
    src: &TimelineSyncobj<E>,
    src_point: u64,
    dst: &mut TimelineSyncobj<E>,
    dst_point: u64,
    resv: &mut DmaResvSlot<S>,
    flags: u32,
    fence_id: u64,
) -> Result<SyncFence, ExplicitSyncError> {
    validate_sync_file_flags(flags)?;
    src.transfer_to(dst, src_point, dst_point)
        .map_err(ExplicitSyncError::Syncobj)?;
    let eff_point = if dst_point == 0 { 1 } else { dst_point };
    let signaled = dst.query(0).map_err(ExplicitSyncError::Syncobj)? >= eff_point;
    let fence = SyncFence {
        id: fence_id,
        timeline_point: eff_point,
        signaled,
    };
    resv.import_sync_file(flags, fence)?;
    resv.export_sync_file(flags)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn explicit_sync_export_import_monotonic_and_flag_validation() {
        assert_eq!(
            validate_sync_file_flags(0),
            Err(ExplicitSyncError::InvalidFlags)
        );
        assert_eq!(
            validate_sync_file_flags(0x10),
            Err(ExplicitSyncError::InvalidFlags)
        );

        let mut resv = DmaResvSlot::<2>::new();
        let f5 = SyncFence {
            id: 1,
            timeline_point: 5,
            signaled: false,
        };
        let f3 = SyncFence {
            id: 2,
            timeline_point: 3,
            signaled: false,
        };
        resv.import_sync_file(DMA_BUF_SYNC_FILE_WRITE, f5).unwrap();
        // Regression attempt must NOT lower the exclusive write fence point.
        resv.import_sync_file(DMA_BUF_SYNC_FILE_WRITE, f3).unwrap();
        assert_eq!(resv.exclusive_write().timeline_point, 5);

        let f9 = SyncFence {
            id: 3,
            timeline_point: 9,
            signaled: false,
        };
        resv.import_sync_file(DMA_BUF_SYNC_FILE_READ, f9).unwrap();
        // Per Linux dma_buf_export_sync_file:
        // - READ waits on the exclusive write fence only (5).
        // - WRITE and RW wait on both write and pending shared read fences (9).
        assert_eq!(
            resv.export_sync_file(DMA_BUF_SYNC_FILE_READ)
                .unwrap()
                .timeline_point,
            5
        );
        assert_eq!(
            resv.export_sync_file(DMA_BUF_SYNC_FILE_WRITE)
                .unwrap()
                .timeline_point,
            9
        );
        assert_eq!(
            resv.export_sync_file(DMA_BUF_SYNC_FILE_RW)
                .unwrap()
                .timeline_point,
            9
        );

        // Fill remaining shared read slot, then confirm RW import failure is atomic.
        let f7 = SyncFence {
            id: 4,
            timeline_point: 7,
            signaled: false,
        };
        resv.import_sync_file(DMA_BUF_SYNC_FILE_READ, f7).unwrap();
        let f12 = SyncFence {
            id: 5,
            timeline_point: 12,
            signaled: false,
        };
        assert_eq!(
            resv.import_sync_file(DMA_BUF_SYNC_FILE_RW, f12),
            Err(ExplicitSyncError::TableFull)
        );
        assert_eq!(resv.exclusive_write().timeline_point, 5);
    }

    #[test]
    fn syncobj_transfer_with_export_roundtrip() {
        let mut src = TimelineSyncobj::<4>::new(false);
        let mut dst = TimelineSyncobj::<4>::new(false);
        let mut resv = DmaResvSlot::<4>::new();
        src.signal(4);

        let exported =
            syncobj_transfer_with_export(&src, 4, &mut dst, 8, &mut resv, DMA_BUF_SYNC_FILE_RW, 42)
                .unwrap();
        assert_eq!(exported.id, 42);
        assert_eq!(exported.timeline_point, 8);
        assert!(exported.signaled);
        assert_eq!(dst.query(0), Ok(8));
    }
}

#[cfg(kani)]
mod explicit_sync_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_validate_sync_file_flags_exact() {
        let flags: u32 = kani::any();
        let res = validate_sync_file_flags(flags);
        assert_eq!(
            res.is_ok(),
            flags != 0 && (flags & !DMA_BUF_SYNC_FILE_RW) == 0
        );
    }

    #[kani::proof]
    fn kani_dma_resv_write_import_monotonic() {
        let mut resv = DmaResvSlot::<1>::new();
        let p1: u64 = kani::any();
        let p2: u64 = kani::any();
        resv.import_sync_file(
            DMA_BUF_SYNC_FILE_WRITE,
            SyncFence {
                id: 1,
                timeline_point: p1,
                signaled: false,
            },
        )
        .unwrap();
        let mid = resv.exclusive_write().timeline_point;
        resv.import_sync_file(
            DMA_BUF_SYNC_FILE_WRITE,
            SyncFence {
                id: 2,
                timeline_point: p2,
                signaled: false,
            },
        )
        .unwrap();
        let end = resv.exclusive_write().timeline_point;
        assert!(end >= mid);
        assert!(end >= p1 && end >= p2);
    }
}
