//! Single-fetch TOCTOU eliminator tokens (`SingleFetchGuard` and
//! `CopyOnceSlice`) for ioctl/syscall decoders (`M7.8e-part2`).
//!
//! Enforces that untrusted userspace bytes are copied into kernel-owned memory
//! **once**, validated once on that immutable snapshot, and consumed without
//! re-reading mutable userspace memory.

use crate::SecurityError;

/// Linear single-pass cursor over a kernel-owned byte slice copied once from
/// userspace, preventing double-fetch TOCTOU races.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyOnceSlice<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> CopyOnceSlice<'a> {
    /// Wraps a kernel-owned immutable snapshot `buf` (already copied once from userspace).
    #[inline]
    pub const fn from_kernel_snapshot(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    /// Returns remaining unread bytes.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.offset
    }

    /// Consumes `len` bytes sequentially; never re-reads earlier bytes.
    #[inline]
    pub fn take_bytes(&mut self, len: usize) -> Result<&'a [u8], SecurityError> {
        let Some(end) = self.offset.checked_add(len) else {
            return Err(SecurityError::Einval);
        };
        if end > self.buf.len() {
            return Err(SecurityError::Einval);
        }
        let slice = &self.buf[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    /// Consumes a little-endian `u32`.
    #[inline]
    pub fn take_u32_le(&mut self) -> Result<u32, SecurityError> {
        let bytes = self.take_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Consumes a little-endian `u64`.
    #[inline]
    pub fn take_u64_le(&mut self) -> Result<u64, SecurityError> {
        let bytes = self.take_bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

/// Linear state-machine token guaranteeing a single-fetch value `T` is
/// validated before consumption and cannot be re-fetched or reused.
#[derive(Debug)]
pub struct SingleFetchGuard<T: Copy> {
    value: T,
}

/// Validated single-fetch value ready to be consumed exactly once.
#[derive(Debug)]
pub struct ValidatedFetch<T: Copy> {
    value: T,
}

impl<T: Copy> SingleFetchGuard<T> {
    /// Captures a single-copy value `value` into an unvalidated guard.
    #[inline]
    pub const fn from_single_copy(value: T) -> Self {
        Self { value }
    }

    /// Validates `self` exactly once, consuming the unvalidated token and
    /// returning a [`ValidatedFetch`] on success.
    #[inline]
    pub fn validate<F>(self, validator: F) -> Result<ValidatedFetch<T>, SecurityError>
    where
        F: FnOnce(&T) -> Result<(), SecurityError>,
    {
        validator(&self.value)?;
        Ok(ValidatedFetch { value: self.value })
    }
}

impl<T: Copy> ValidatedFetch<T> {
    /// Consumes the validated token and yields the underlying `T`.
    #[inline]
    pub const fn consume(self) -> T {
        self.value
    }
}
