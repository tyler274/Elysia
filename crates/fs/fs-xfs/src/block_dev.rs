//! Block device abstraction for on-disk read/write XFS v5 (`no_std` compatible).

use crate::XfsError;
use alloc::vec::Vec;

/// Synchronous random-access byte/block storage backing [`crate::disk_fs::DiskXfs`].
pub trait XfsBlockDevice {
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
        Ok(())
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

impl XfsBlockDevice for MemBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError> {
        let end = check_io_bounds(offset, out.len(), self.size_bytes())?;
        let start = usize::try_from(offset).map_err(|_| XfsError::Overflow)?;
        let stop = usize::try_from(end).map_err(|_| XfsError::Overflow)?;
        out.copy_from_slice(&self.data[start..stop]);
        Ok(())
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        let end = check_io_bounds(offset, data.len(), self.size_bytes())?;
        let start = usize::try_from(offset).map_err(|_| XfsError::Overflow)?;
        let stop = usize::try_from(end).map_err(|_| XfsError::Overflow)?;
        self.data[start..stop].copy_from_slice(data);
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
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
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
