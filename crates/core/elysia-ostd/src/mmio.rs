//! Bounds-checked memory-mapped I/O register windows.
//!
//! An [`MmioRegion`] names a range of device registers that the kernel has
//! mapped as device memory (uncached or write-combining). Once one exists,
//! drivers access registers with [`read`](MmioRegion::read) and
//! [`write`](MmioRegion::write), which check that each access is in bounds and
//! naturally aligned and then perform a single volatile load or store of the
//! register's width. No raw pointers reach driver code.
//!
//! Creating a region is the only `unsafe` step: the caller vouches for the
//! mapping. In Elysia that is done once, in the kernel's `map_mmio` helpers,
//! right after the page tables are written.

use core::mem::{align_of, size_of};

use elysia_core::error::{KernelError, Result};
use memory::address::VA;

mod sealed {
    pub trait Sealed {}
    impl Sealed for u8 {}
    impl Sealed for u16 {}
    impl Sealed for u32 {}
    impl Sealed for u64 {}
}

/// All-ones bus-fault / hot-unplug sentinel for 32-bit MMIO reads (`DAB-1213`).
pub const MMIO_POISON_U32: u32 = 0xFFFF_FFFF;

/// All-ones bus-fault / hot-unplug sentinel for 64-bit MMIO reads (`DAB-1213`).
pub const MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Hard upper bound on bounded MMIO register polling iterations (`CWE-835`).
pub const MAX_MMIO_POLL_ITERS: u32 = 1_000_000;

/// Pure-safe validator for PCI BAR / MMIO physical address windows (`DAB-1213`).
///
/// Rejects null, 32-bit and 64-bit all-ones poison bases, zero length,
/// `base + len` overflow, and windows extending beyond `bus_limit`.
#[must_use]
pub const fn check_mmio_bar_window(base: u64, len: u64, bus_limit: u64) -> bool {
    if base == 0
        || base == MMIO_POISON_U32 as u64
        || base == MMIO_POISON_U64
        || len == 0
        || bus_limit == 0
    {
        return false;
    }
    match base.checked_add(len) {
        Some(end) => end <= bus_limit,
        None => false,
    }
}

/// Fixed-size single-read snapshot of a device-writable DMA descriptor (`CWE-367`).
///
/// Copies bytes once via volatile loads so validators never double-fetch mutable
/// device memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyOnceDmaDesc<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> CopyOnceDmaDesc<N> {
    /// Reads `N` bytes once from `region` at `offset` via volatile loads.
    pub fn snapshot_volatile(region: &MmioRegion, offset: usize) -> Result<Self> {
        let mut bytes = [0u8; N];
        region.read_bytes(offset, &mut bytes)?;
        Ok(Self { bytes })
    }

    /// Returns the immutable snapshotted descriptor bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }
}

/// Register widths that may be read or written through an [`MmioRegion`].
///
/// Sealed: device registers are accessed as 8-, 16-, 32- or 64-bit unsigned
/// integers, each as one bus transaction.
pub trait MmioValue: sealed::Sealed + Copy {}
impl MmioValue for u8 {}
impl MmioValue for u16 {}
impl MmioValue for u32 {}
impl MmioValue for u64 {}

/// A window of device registers mapped into the kernel address space.
///
/// Every access is checked against the window length and the register
/// width's natural alignment, so a bad offset is reported as
/// [`KernelError::InvalidValue`] instead of touching unrelated memory.
#[derive(Clone, Debug)]
pub struct MmioRegion {
    base: *mut u8,
    len: usize,
}

// SAFETY: `MmioRegion::new` / `from_ptr` require that `base..base + len` be
// mapped device memory (or unaliased exclusive memory in host tests) that is
// safe for unsynchronized volatile access across threads.
unsafe impl Send for MmioRegion {}
// SAFETY: Shared access only performs bounds- and alignment-checked volatile
// loads/stores through `base` per the constructor's safety contract.
unsafe impl Sync for MmioRegion {}

impl MmioRegion {
    /// Wraps an existing mapping of `len` bytes of device registers from a
    /// provenance-bearing pointer `base`.
    ///
    /// # Safety
    ///
    /// For as long as this region or any region derived from it exists:
    ///
    /// - `base..base + len` must stay mapped, valid for reads and writes, and
    ///   carry provenance covering all `len` bytes.
    /// - The range must be device memory, or memory that no other code
    ///   accesses concurrently. Volatile accesses through a shared region
    ///   are not synchronised, which is only sound for device registers.
    /// - No Rust reference may point into the range.
    pub const unsafe fn from_ptr(base: *mut u8, len: usize) -> Self {
        Self { base, len }
    }

    /// Wraps an existing mapping of `len` bytes of device registers at `base`.
    ///
    /// # Safety
    ///
    /// For as long as this region or any region derived from it exists:
    ///
    /// - `base..base + len` must stay mapped and readable and writable,
    ///   and `base` must carry exposed provenance for the whole range (an
    ///   integer address from a page-table mapping does).
    /// - The range must be device memory, or memory that no other code
    ///   accesses concurrently. Volatile accesses through a shared region
    ///   are not synchronised, which is only sound for device registers.
    /// - No Rust reference may point into the range.
    pub unsafe fn new(base: VA, len: usize) -> Self {
        // SAFETY: Forwarded preconditions from `MmioRegion::new`.
        unsafe { Self::from_ptr(core::ptr::with_exposed_provenance_mut(base.value()), len) }
    }

    /// Virtual address of the first register.
    #[inline]
    pub fn base(&self) -> VA {
        VA::from_value(self.base.addr())
    }

    /// Length of the window in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the window is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the sub-window `offset..offset + len`.
    ///
    /// Fails if it does not lie entirely within this window.
    pub fn subregion(&self, offset: usize, len: usize) -> Result<Self> {
        let end = offset.checked_add(len).ok_or(KernelError::InvalidValue)?;
        if end > self.len {
            return Err(KernelError::InvalidValue);
        }
        // SAFETY: `offset..end` lies inside `self`, whose contract covers it.
        Ok(unsafe { Self::from_ptr(self.base.byte_add(offset), len) })
    }

    /// Checks that a `V` at `offset` lies inside the window and is aligned,
    /// and returns a provenance-preserving pointer to it.
    fn checked_ptr<V: MmioValue>(&self, offset: usize) -> Result<*mut V> {
        let end = offset
            .checked_add(size_of::<V>())
            .ok_or(KernelError::InvalidValue)?;
        let addr = self.base.addr().wrapping_add(offset);
        if end > self.len || !addr.is_multiple_of(align_of::<V>()) {
            return Err(KernelError::InvalidValue);
        }
        // SAFETY: `end <= self.len` guarantees `offset` stays within the
        // `self.len`-byte allocation referenced by `self.base`.
        Ok(unsafe { self.base.byte_add(offset).cast::<V>() })
    }

    /// Volatile load of the `V`-wide register at byte `offset`.
    ///
    /// Fails if the register is out of bounds or misaligned.
    #[inline]
    pub fn read<V: MmioValue>(&self, offset: usize) -> Result<V> {
        let ptr = self.checked_ptr::<V>(offset)?;
        // SAFETY: `checked_ptr` proved the access lies inside the window and
        // is aligned for `V`; `new`/`from_ptr`'s contract makes the window
        // mapped, valid for unsynchronised volatile access and free of Rust
        // references. `V` is a primitive integer, so every bit pattern is valid.
        Ok(unsafe { ptr.cast_const().read_volatile() })
    }

    /// Volatile store of `val` to the `V`-wide register at byte `offset`.
    ///
    /// Fails if the register is out of bounds or misaligned.
    #[inline]
    pub fn write<V: MmioValue>(&self, offset: usize, val: V) -> Result<()> {
        let ptr = self.checked_ptr::<V>(offset)?;
        // SAFETY: as in `read`; the window is writable by constructor contract.
        unsafe { ptr.write_volatile(val) };
        Ok(())
    }

    /// Performs a bounds-checked volatile byte-by-byte copy from `offset` into `dst`.
    ///
    /// Fails with [`KernelError::InvalidValue`] without touching memory if
    /// `offset..offset + dst.len()` overflows or lies outside the window.
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(dst.len())
            .ok_or(KernelError::InvalidValue)?;
        if end > self.len {
            return Err(KernelError::InvalidValue);
        }
        for (i, slot) in dst.iter_mut().enumerate() {
            // SAFETY: `end <= self.len` guarantees `offset + i < self.len`,
            // staying inside the window covered by `self.base`'s provenance.
            *slot = unsafe { self.base.byte_add(offset + i).cast_const().read_volatile() };
        }
        Ok(())
    }

    /// Performs a bounds-checked volatile byte-by-byte copy from `src` into `offset`.
    ///
    /// Fails with [`KernelError::InvalidValue`] without touching memory if
    /// `offset..offset + src.len()` overflows or lies outside the window.
    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(src.len())
            .ok_or(KernelError::InvalidValue)?;
        if end > self.len {
            return Err(KernelError::InvalidValue);
        }
        for (i, &byte) in src.iter().enumerate() {
            // SAFETY: `end <= self.len` guarantees `offset + i < self.len`,
            // staying inside the writable window covered by `self.base`.
            unsafe { self.base.byte_add(offset + i).write_volatile(byte) };
        }
        Ok(())
    }

    /// Overwrites `offset..offset + len` with volatile zeroes followed by a
    /// `SeqCst` compiler fence so the wipe cannot be elided.
    pub fn zero_bytes(&self, offset: usize, len: usize) -> Result<()> {
        let end = offset.checked_add(len).ok_or(KernelError::InvalidValue)?;
        if end > self.len {
            return Err(KernelError::InvalidValue);
        }
        for i in 0..len {
            // SAFETY: `end <= self.len` guarantees `offset + i < self.len`,
            // staying inside the writable window covered by `self.base`.
            unsafe { self.base.byte_add(offset + i).write_volatile(0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// Reads a 32-bit register and rejects [`MMIO_POISON_U32`] bus-fault reads.
    #[inline]
    pub fn read_u32_checked(&self, offset: usize) -> Result<u32> {
        let val = self.read::<u32>(offset)?;
        if val == MMIO_POISON_U32 {
            return Err(KernelError::InvalidValue);
        }
        Ok(val)
    }

    /// Reads a 64-bit register and rejects [`MMIO_POISON_U64`] bus-fault reads.
    #[inline]
    pub fn read_u64_checked(&self, offset: usize) -> Result<u64> {
        let val = self.read::<u64>(offset)?;
        if val == MMIO_POISON_U64 {
            return Err(KernelError::InvalidValue);
        }
        Ok(val)
    }

    /// Polls a 32-bit register until `(val & mask) == expected`, failing closed
    /// on [`MMIO_POISON_U32`], invalid iteration budget, or timeout (`CWE-835`).
    pub fn poll_u32_mask_bounded(
        &self,
        offset: usize,
        mask: u32,
        expected: u32,
        max_iters: u32,
    ) -> Result<u32> {
        if max_iters == 0 || max_iters > MAX_MMIO_POLL_ITERS {
            return Err(KernelError::InvalidValue);
        }
        for _ in 0..max_iters {
            let val = self.read_u32_checked(offset)?;
            if (val & mask) == expected {
                return Ok(val);
            }
            core::hint::spin_loop();
        }
        Err(KernelError::InvalidValue)
    }
}

/// Bounds-, stride-, and alignment-checked array of `V`-wide registers inside
/// an [`MmioRegion`].
#[derive(Clone, Debug)]
pub struct MmioArray<V: MmioValue> {
    region: MmioRegion,
    base_offset: usize,
    count: usize,
    stride: usize,
    _marker: core::marker::PhantomData<V>,
}

impl<V: MmioValue> MmioArray<V> {
    /// Creates a checked view of `count` registers spaced `stride` bytes apart
    /// starting at `base_offset`.
    pub fn new(
        region: MmioRegion,
        base_offset: usize,
        count: usize,
        stride: usize,
    ) -> Result<Self> {
        if count > 0 {
            if stride < size_of::<V>() || !stride.is_multiple_of(align_of::<V>()) {
                return Err(KernelError::InvalidValue);
            }
            let span = (count - 1)
                .checked_mul(stride)
                .and_then(|s| s.checked_add(size_of::<V>()))
                .ok_or(KernelError::InvalidValue)?;
            let end = base_offset
                .checked_add(span)
                .ok_or(KernelError::InvalidValue)?;
            let addr = region.base.addr().wrapping_add(base_offset);
            if end > region.len || !addr.is_multiple_of(align_of::<V>()) {
                return Err(KernelError::InvalidValue);
            }
        }
        Ok(Self {
            region,
            base_offset,
            count,
            stride,
            _marker: core::marker::PhantomData,
        })
    }

    /// Number of register elements in the array.
    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when the array has zero elements.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn offset_of(&self, index: usize) -> Result<usize> {
        if index >= self.count {
            return Err(KernelError::InvalidValue);
        }
        index
            .checked_mul(self.stride)
            .and_then(|d| self.base_offset.checked_add(d))
            .ok_or(KernelError::InvalidValue)
    }

    /// Volatile load of element `index`.
    #[inline]
    pub fn read(&self, index: usize) -> Result<V> {
        let off = self.offset_of(index)?;
        self.region.read::<V>(off)
    }

    /// Volatile store of `val` into element `index`.
    #[inline]
    pub fn write(&self, index: usize, val: V) -> Result<()> {
        let off = self.offset_of(index)?;
        self.region.write::<V>(off, val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backs a region with ordinary memory; the tests are single-threaded,
    /// which satisfies the "no concurrent access" arm of `new`'s contract.
    fn region(buf: &mut [u64]) -> MmioRegion {
        // SAFETY: `buf` outlives every use in the test that created it, is
        // only reached through this region, and is accessed from one thread.
        unsafe { MmioRegion::from_ptr(buf.as_mut_ptr().cast(), size_of_val(buf)) }
    }

    #[test]
    fn reads_and_writes_each_width() {
        let mut backing = [0u64; 4];
        let r = region(&mut backing);
        r.write::<u64>(0, 0x1122_3344_5566_7788).unwrap();
        r.write::<u32>(8, 0xdead_beef).unwrap();
        r.write::<u16>(12, 0xcafe).unwrap();
        r.write::<u8>(14, 0x5a).unwrap();
        assert_eq!(r.read::<u64>(0).unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(r.read::<u32>(8).unwrap(), 0xdead_beef);
        assert_eq!(r.read::<u16>(12).unwrap(), 0xcafe);
        assert_eq!(r.read::<u8>(14).unwrap(), 0x5a);
        assert_eq!(r.read::<u32>(4).unwrap(), 0x1122_3344);
    }

    #[test]
    fn rejects_out_of_bounds_and_misaligned() {
        let mut backing = [0u64; 2];
        let r = region(&mut backing);
        assert!(r.read::<u64>(8).is_ok());
        assert!(r.read::<u64>(16).is_err());
        assert!(r.read::<u32>(14).is_err());
        assert!(r.read::<u8>(16).is_err());
        assert!(r.read::<u32>(2).is_err());
        assert!(r.write::<u16>(1, 0).is_err());
        assert!(r.read::<u64>(usize::MAX - 3).is_err());
        assert_eq!(backing, [0, 0]);
    }

    #[test]
    fn subregion_is_bounded_and_offset() {
        let mut backing = [0u64; 4];
        let r = region(&mut backing);
        let sub = r.subregion(16, 16).unwrap();
        assert_eq!(sub.len(), 16);
        assert_eq!(sub.base().value(), r.base().value() + 16);
        sub.write::<u32>(0, 7).unwrap();
        assert_eq!(r.read::<u32>(16).unwrap(), 7);
        assert!(sub.read::<u64>(16).is_err());
        assert!(r.subregion(16, 17).is_err());
        assert!(r.subregion(usize::MAX, 2).is_err());
        assert!(r.subregion(32, 0).unwrap().is_empty());
    }

    #[test]
    fn read_write_bytes_and_mmio_array() {
        let mut backing = [0u64; 4];
        let r = region(&mut backing);
        let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55];
        r.write_bytes(3, &payload).unwrap();
        let mut out = [0u8; 5];
        r.read_bytes(3, &mut out).unwrap();
        assert_eq!(out, payload);
        assert!(r.read_bytes(30, &mut out).is_err());
        assert!(r.write_bytes(usize::MAX - 1, &payload).is_err());
        r.zero_bytes(3, 5).unwrap();
        r.read_bytes(3, &mut out).unwrap();
        assert_eq!(out, [0u8; 5]);
        assert!(r.zero_bytes(30, 5).is_err());
        assert!(r.zero_bytes(usize::MAX, 2).is_err());

        let arr = MmioArray::<u32>::new(r.clone(), 8, 4, 4).unwrap();
        assert_eq!(arr.len(), 4);
        assert!(!arr.is_empty());
        for i in 0..4u32 {
            arr.write(i as usize, 0xA000 + i).unwrap();
        }
        for i in 0..4u32 {
            assert_eq!(arr.read(i as usize).unwrap(), 0xA000 + i);
        }
        assert!(arr.read(4).is_err());
        assert!(MmioArray::<u32>::new(r.clone(), 0, 2, 2).is_err());
        assert!(MmioArray::<u32>::new(r.clone(), 2, 2, 4).is_err());
        assert!(MmioArray::<u32>::new(r, 24, 3, 4).is_err());
    }

    #[test]
    fn poison_mmio_poll_bar_and_copy_once_fail_closed() {
        assert!(check_mmio_bar_window(0xFE00_0000, 0x1000, 0x1_0000_0000));
        assert!(!check_mmio_bar_window(0, 0x1000, 0x1_0000_0000));
        assert!(!check_mmio_bar_window(
            MMIO_POISON_U32 as u64,
            0x1000,
            u64::MAX
        ));
        assert!(!check_mmio_bar_window(MMIO_POISON_U64, 0x1000, u64::MAX));
        assert!(!check_mmio_bar_window(u64::MAX - 4, 16, u64::MAX));

        let mut backing = [0u64; 2];
        let r = region(&mut backing);
        r.write::<u32>(0, MMIO_POISON_U32).unwrap();
        assert!(r.read_u32_checked(0).is_err());
        assert!(r.poll_u32_mask_bounded(0, 1, 1, 8).is_err());

        r.write::<u64>(8, MMIO_POISON_U64).unwrap();
        assert!(r.read_u64_checked(8).is_err());

        r.write::<u32>(0, 0x0000_0005).unwrap();
        assert_eq!(r.poll_u32_mask_bounded(0, 0x1, 0x1, 8).unwrap(), 5);
        assert!(r.poll_u32_mask_bounded(0, 0x1, 0x1, 0).is_err());
        assert!(
            r.poll_u32_mask_bounded(0, 0x1, 0x1, MAX_MMIO_POLL_ITERS + 1)
                .is_err()
        );

        let snap = CopyOnceDmaDesc::<4>::snapshot_volatile(&r, 0).unwrap();
        assert_eq!(snap.as_bytes(), &5u32.to_ne_bytes());
    }
}
