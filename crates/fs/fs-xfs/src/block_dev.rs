//! Block device abstraction for on-disk read/write XFS v5 (`no_std` compatible).

use crate::XfsError;
use alloc::vec::Vec;

/// Synchronous random-access byte/block storage backing [`crate::disk_fs::DiskXfs`].
pub trait XfsBlockDevice {
    /// An external journal if explicitly supplied by the caller.
    fn external_log(&self) -> Option<&dyn XfsBlockDevice> {
        None
    }

    /// Submit external journal I/O. Flush must cover both devices.
    fn write_external_log(&mut self, _off: u64, _data: &[u8]) -> Result<(), XfsError> {
        Err(XfsError::UnsupportedVersion)
    }

    /// Write uncommitted realtime data. Flush must cover this device too.
    fn write_realtime(&mut self, _off: u64, _bytes: &[u8]) -> Result<(), XfsError> {
        Err(XfsError::UnsupportedVersion)
    }

    /// An optional separate realtime data device.
    fn realtime(&self) -> Option<&dyn XfsBlockDevice> {
        None
    }

    /// Total addressable capacity of the device in bytes.
    fn size_bytes(&self) -> u64;

    /// Reads exactly `out.len()` bytes starting at `offset`.
    ///
    /// # Errors
    /// Returns [`XfsError::Overflow`] or [`XfsError::InvalidGeometry`] if out of bounds.
    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError>;

    /// Writes `data` starting at `offset`.
    ///
    /// # Errors
    /// Returns [`XfsError::Overflow`] or [`XfsError::InvalidGeometry`] if out of bounds.
    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError>;

    /// Flushes all buffered writes to stable storage.
    ///
    /// # Errors
    /// Returns [`XfsError`] if the backing device cannot persist writes.
    fn flush(&mut self) -> Result<(), XfsError> {
        Err(XfsError::UnsupportedVersion)
    }
}

/// Validates that `[offset, offset + len)` fits within `capacity`.
#[inline]
pub(crate) fn check_io_bounds(offset: u64, len: usize, capacity: u64) -> Result<u64, XfsError> {
    let end = offset.checked_add(len as u64).ok_or(XfsError::Overflow)?;
    if end > capacity {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(end)
}

/// In-memory [`XfsBlockDevice`] backed by an owned byte vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemBlockDevice {
    data: Vec<u8>,
    flush_count: u64,
}

impl MemBlockDevice {
    /// Creates a zero-initialized device image of `size_bytes` bytes.
    #[must_use]
    pub fn new(size_bytes: usize) -> Self {
        Self {
            data: alloc::vec![0u8; size_bytes],
            flush_count: 0,
        }
    }

    /// Wraps an existing byte vector as a block device.
    #[must_use]
    pub const fn from_vec(data: Vec<u8>) -> Self {
        Self {
            data,
            flush_count: 0,
        }
    }

    /// Returns the number of explicit `flush` calls observed.
    #[must_use]
    pub const fn flush_count(&self) -> u64 {
        self.flush_count
    }

    /// Borrows the raw backing bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the device and returns its backing byte vector.
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }
}

impl MemBlockDevice {
    fn range(&self, offset: u64, len: usize) -> Result<core::ops::Range<usize>, XfsError> {
        let end = check_io_bounds(offset, len, self.size_bytes())?;
        // Both limits are bounded by the backing Vec's length.
        Ok(offset as usize..end as usize)
    }
}

impl XfsBlockDevice for MemBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError> {
        let range = self.range(offset, out.len())?;
        out.copy_from_slice(&self.data[range]);
        Ok(())
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        let range = self.range(offset, data.len())?;
        self.data[range].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        self.flush_count = self.flush_count.saturating_add(1);
        Ok(())
    }
}

/// Host file-backed [`XfsBlockDevice`] for `mkfs.xfs` / `xfs_repair` interop testing.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct FileBlockDevice {
    file: std::fs::File,
    len: u64,
}

#[cfg(feature = "std")]
impl FileBlockDevice {
    /// Opens an existing image file read-write.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if the file cannot be opened or queried.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, XfsError> {
        Self::open_with_access(path, true)
    }

    /// Opens an existing image with no OS write permission.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if the file cannot be opened or queried.
    pub fn open_read_only(path: impl AsRef<std::path::Path>) -> Result<Self, XfsError> {
        Self::open_with_access(path, false)
    }

    fn open_with_access(
        path: impl AsRef<std::path::Path>,
        writable: bool,
    ) -> Result<Self, XfsError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(writable)
            .open(path)
            .map_err(|_| XfsError::InvalidGeometry)?;
        let len = file
            .metadata()
            .map_err(|_| XfsError::InvalidGeometry)?
            .len();
        Ok(Self { file, len })
    }
}

#[cfg(feature = "std")]
impl XfsBlockDevice for FileBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.len
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError> {
        use std::os::unix::fs::FileExt;
        let _ = check_io_bounds(offset, out.len(), self.len)?;
        self.file
            .read_exact_at(out, offset)
            .map_err(|_| XfsError::InvalidGeometry)
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        use std::os::unix::fs::FileExt;
        let _ = check_io_bounds(offset, data.len(), self.len)?;
        self.file
            .write_all_at(data, offset)
            .map_err(|_| XfsError::InvalidGeometry)
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        self.file.sync_all().map_err(|_| XfsError::InvalidGeometry)
    }
}

/// Bounded, direct-mapped read cache with write-through invalidation. Reads
/// fetch 4 KiB only on first access. Never acknowledges a flush on its own.
/// A kernel can put the volume behind its own lock. The std version also
/// supports shared readers.
pub struct CachedDevice<D> {
    inner: D,
    slots: Vec<CacheSlot>,
}

type Page = Option<(u64, Vec<u8>)>;
#[cfg(feature = "std")]
type CacheSlot = std::sync::Mutex<Page>;
#[cfg(not(feature = "std"))]
type CacheSlot = core::cell::RefCell<Page>;

impl<D: XfsBlockDevice> CachedDevice<D> {
    /// Budget in pages. A zero budget turns caching off.
    ///
    /// # Errors
    /// Returns [`XfsError::NoSpace`] if allocating the slot table fails.
    pub fn new(inner: D, pages: usize) -> Result<Self, XfsError> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(pages)
            .map_err(|_| XfsError::NoSpace)?;
        slots.resize_with(pages, CacheSlot::default);
        Ok(Self { inner, slots })
    }

    /// Drops all cached reads. All writes have already reached the device.
    pub fn into_inner(self) -> D {
        self.inner
    }

    fn update_slot<T>(
        slot: &CacheSlot,
        op: impl FnOnce(&mut Page) -> Result<T, XfsError>,
    ) -> Result<T, XfsError> {
        #[cfg(feature = "std")]
        let mut entry = slot.lock().map_err(|_| XfsError::InvalidGeometry)?;
        #[cfg(not(feature = "std"))]
        let mut entry = slot
            .try_borrow_mut()
            .map_err(|_| XfsError::InvalidGeometry)?;
        op(&mut entry)
    }

    fn update<T>(
        &self,
        page: u64,
        op: impl FnOnce(&mut Page) -> Result<T, XfsError>,
    ) -> Result<T, XfsError> {
        let idx = (page % (self.slots.len() as u64)) as usize;
        Self::update_slot(&self.slots[idx], op)
    }
}

impl<D: XfsBlockDevice> XfsBlockDevice for CachedDevice<D> {
    fn external_log(&self) -> Option<&dyn XfsBlockDevice> {
        self.inner.external_log()
    }

    fn write_external_log(&mut self, o: u64, d: &[u8]) -> Result<(), XfsError> {
        self.inner.write_external_log(o, d)
    }

    fn write_realtime(&mut self, o: u64, d: &[u8]) -> Result<(), XfsError> {
        self.inner.write_realtime(o, d)
    }

    fn realtime(&self) -> Option<&dyn XfsBlockDevice> {
        self.inner.realtime()
    }

    fn size_bytes(&self) -> u64 {
        self.inner.size_bytes()
    }

    fn read_bytes(&self, offset: u64, mut out: &mut [u8]) -> Result<(), XfsError> {
        check_io_bounds(offset, out.len(), self.size_bytes())?;
        if self.slots.is_empty() {
            return self.inner.read_bytes(offset, out);
        }
        let mut pos = offset;
        while !out.is_empty() {
            let page = pos / 4096;
            let at = (pos % 4096) as usize;
            let n = (4096 - at).min(out.len());
            self.update(page, |slot| {
                if slot.as_ref().map(|(p, _)| *p) != Some(page) {
                    // Allocate only the mapped portion of a final page. A
                    // failed allocation must leave the previous slot intact.
                    let page_off = page.checked_mul(4096).ok_or(XfsError::Overflow)?;
                    let avail = self
                        .inner
                        .size_bytes()
                        .checked_sub(page_off)
                        .ok_or(XfsError::InvalidGeometry)?;
                    let len = avail.min(4096) as usize;
                    let mut data = Vec::new();
                    data.try_reserve_exact(len).map_err(|_| XfsError::NoSpace)?;
                    data.resize_with(len, u8::default);
                    self.inner.read_bytes(page_off, &mut data)?;
                    *slot = Some((page, data));
                }
                let (_, data) = slot.as_ref().ok_or(XfsError::InvalidGeometry)?;
                let stop = at.checked_add(n).ok_or(XfsError::Overflow)?;
                let slice = data.get(at..stop).ok_or(XfsError::InvalidGeometry)?;
                out[..n].copy_from_slice(slice);
                Ok(())
            })?;
            pos = pos.checked_add(n as u64).ok_or(XfsError::Overflow)?;
            out = &mut out[n..];
        }
        Ok(())
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        let end = check_io_bounds(offset, data.len(), self.size_bytes())?;
        if !self.slots.is_empty() && !data.is_empty() {
            let first_page = offset / 4096;
            let last_page = (end - 1) / 4096;
            if last_page - first_page >= self.slots.len() as u64 {
                for slot in &self.slots {
                    Self::update_slot(slot, |entry| {
                        *entry = None;
                        Ok(())
                    })?;
                }
            } else {
                for p in first_page..=last_page {
                    self.update(p, |slot| {
                        *slot = None;
                        Ok(())
                    })?;
                }
            }
        }
        self.inner.write_bytes(offset, data)
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        self.inner.flush()
    }
}

/// Matching data, optional journal and optional realtime devices. The caller
/// must guarantee that the devices do not alias one another.
pub struct DeviceSet<D> {
    /// Primary XFS volume.
    pub data: D,
    /// External log, exactly when `sb_logstart` is zero and `sb_logblocks` is nonzero.
    pub log: Option<D>,
    /// Separate realtime data region.
    pub realtime: Option<D>,
}

fn write_aux<D: XfsBlockDevice>(
    device: &mut Option<D>,
    offset: u64,
    bytes: &[u8],
) -> Result<(), XfsError> {
    device
        .as_mut()
        .ok_or(XfsError::UnsupportedVersion)?
        .write_bytes(offset, bytes)
}

impl<D: XfsBlockDevice> XfsBlockDevice for DeviceSet<D> {
    fn size_bytes(&self) -> u64 {
        self.data.size_bytes()
    }

    fn read_bytes(&self, off: u64, out: &mut [u8]) -> Result<(), XfsError> {
        self.data.read_bytes(off, out)
    }

    fn write_bytes(&mut self, off: u64, bytes: &[u8]) -> Result<(), XfsError> {
        self.data.write_bytes(off, bytes)
    }

    fn external_log(&self) -> Option<&dyn XfsBlockDevice> {
        self.log.as_ref().map(|d| d as &dyn XfsBlockDevice)
    }

    fn write_external_log(&mut self, off: u64, bytes: &[u8]) -> Result<(), XfsError> {
        write_aux(&mut self.log, off, bytes)
    }

    fn write_realtime(&mut self, o: u64, d: &[u8]) -> Result<(), XfsError> {
        write_aux(&mut self.realtime, o, d)
    }

    fn realtime(&self) -> Option<&dyn XfsBlockDevice> {
        self.realtime.as_ref().map(|d| d as &dyn XfsBlockDevice)
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        self.data.flush()?;
        if let Some(rt) = &mut self.realtime {
            rt.flush()?;
        }
        if let Some(log) = &mut self.log {
            log.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_device_read_write_and_large_invalidation() {
        let backing = MemBlockDevice::new(32 * 4096);
        let mut dev = CachedDevice::new(backing, 2).unwrap();
        dev.write_bytes(0, &[0x11; 4096]).unwrap();
        dev.write_bytes(4096, &[0x22; 4096]).unwrap();
        let mut buf = [0u8; 4096];
        dev.read_bytes(0, &mut buf).unwrap();
        assert_eq!(buf, [0x11; 4096]);
        // Write spanning more pages than slots invalidates all slots in one pass.
        dev.write_bytes(0, &[0x33; 16 * 4096]).unwrap();
        dev.read_bytes(0, &mut buf).unwrap();
        assert_eq!(buf, [0x33; 4096]);
    }
}
