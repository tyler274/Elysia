//! Bounded PIO/MMIO exit validation and host-device poison rejection for
//! `elysia-bhyve` (`DAB-114`, `DAB-1213`).
//!
//! All validators are pure `const fn`, `#![forbid(unsafe_code)]`, zero-alloc,
//! and fail closed on overflow, misaligned/oversized accesses, out-of-window
//! addresses, or all-ones PCIe/MMIO bus-fault poison reads.

/// All-ones 32-bit MMIO read sentinel indicating PCIe hot-unplug or bus fault.
pub const MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// All-ones 64-bit MMIO read sentinel indicating PCIe hot-unplug or bus fault.
pub const MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Maximum byte count accepted in a single `KVM_EXIT_IO` exit batch.
pub const MAX_PIO_COUNT: u32 = 4096;

/// Errors returned by `bhyve` PIO/MMIO exit and poison validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitGuardError {
    /// Port I/O access size is not 1, 2, or 4 bytes.
    InvalidIoSize,
    /// Port I/O repetition count is zero or exceeds [`MAX_PIO_COUNT`].
    InvalidIoCount,
    /// `data_offset + size * count` overflowed `usize`.
    IoOffsetOverflow,
    /// `KVM_EXIT_IO` data buffer lies outside the mapped `kvm_run` page.
    IoOutOfBounds,
    /// MMIO access length is not 1, 2, 4, or 8 bytes.
    InvalidMmioLen,
    /// MMIO address or window extent overflowed `u64`.
    MmioAddrOverflow,
    /// MMIO access falls outside the permitted guest-physical window.
    MmioOutsideWindow,
    /// Host device read returned all-ones poison (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`).
    HostDevicePoison,
}

/// Returns `true` when a 32-bit MMIO read matches the hot-unplug/bus-fault poison value.
#[inline]
pub const fn is_poison_u32(val: u32) -> bool {
    val == MMIO_POISON_U32
}

/// Returns `true` when a 64-bit MMIO read matches the hot-unplug/bus-fault poison value.
#[inline]
pub const fn is_poison_u64(val: u64) -> bool {
    val == MMIO_POISON_U64
}

/// Rejects an all-ones 32-bit host-device poison read (`DAB-1213`).
#[inline]
pub const fn check_mmio_read_u32(val: u32) -> Result<u32, ExitGuardError> {
    if is_poison_u32(val) {
        return Err(ExitGuardError::HostDevicePoison);
    }
    Ok(val)
}

/// Rejects an all-ones 64-bit host-device poison read (`DAB-1213`).
#[inline]
pub const fn check_mmio_read_u64(val: u64) -> Result<u64, ExitGuardError> {
    if is_poison_u64(val) {
        return Err(ExitGuardError::HostDevicePoison);
    }
    Ok(val)
}

/// Validates a `KVM_EXIT_IO` access against the mapped `kvm_run` buffer size.
///
/// Enforces `size in {1, 2, 4}`, `1 <= count <= MAX_PIO_COUNT`, and
/// overflow-safe `data_offset + size * count <= run_size`.
#[inline]
pub const fn validate_io_exit(
    size: u8,
    count: u32,
    data_offset: u64,
    run_size: usize,
) -> Result<usize, ExitGuardError> {
    if size != 1 && size != 2 && size != 4 {
        return Err(ExitGuardError::InvalidIoSize);
    }
    if count == 0 || count > MAX_PIO_COUNT {
        return Err(ExitGuardError::InvalidIoCount);
    }
    let total_bytes = match (size as u64).checked_mul(count as u64) {
        Some(v) => v,
        None => return Err(ExitGuardError::IoOffsetOverflow),
    };
    let end = match data_offset.checked_add(total_bytes) {
        Some(v) => v,
        None => return Err(ExitGuardError::IoOffsetOverflow),
    };
    if end > run_size as u64 {
        return Err(ExitGuardError::IoOutOfBounds);
    }
    Ok(data_offset as usize)
}

/// Validates a `KVM_EXIT_MMIO` access strictly inside `[window_start, window_start + window_len)`.
///
/// Enforces `len in {1, 2, 4, 8}`, `window_len > 0`, overflow-safe bounds, and
/// complete containment within the device window.
#[inline]
pub const fn validate_mmio_exit(
    phys_addr: u64,
    len: u32,
    window_start: u64,
    window_len: u64,
) -> Result<(), ExitGuardError> {
    if len != 1 && len != 2 && len != 4 && len != 8 {
        return Err(ExitGuardError::InvalidMmioLen);
    }
    if window_len == 0 {
        return Err(ExitGuardError::MmioOutsideWindow);
    }
    let win_end = match window_start.checked_add(window_len) {
        Some(v) => v,
        None => return Err(ExitGuardError::MmioAddrOverflow),
    };
    let access_end = match phys_addr.checked_add(len as u64) {
        Some(v) => v,
        None => return Err(ExitGuardError::MmioAddrOverflow),
    };
    if phys_addr < window_start || access_end > win_end {
        return Err(ExitGuardError::MmioOutsideWindow);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_exit_bounds_and_validation() {
        assert_eq!(validate_io_exit(1, 1, 0, 4096), Ok(0));
        assert_eq!(validate_io_exit(4, 2, 4088, 4096), Ok(4088));
        assert_eq!(
            validate_io_exit(4, 2, 4089, 4096),
            Err(ExitGuardError::IoOutOfBounds)
        );
        assert_eq!(
            validate_io_exit(3, 1, 0, 4096),
            Err(ExitGuardError::InvalidIoSize)
        );
        assert_eq!(
            validate_io_exit(1, 0, 0, 4096),
            Err(ExitGuardError::InvalidIoCount)
        );
        assert_eq!(
            validate_io_exit(1, MAX_PIO_COUNT + 1, 0, 65536),
            Err(ExitGuardError::InvalidIoCount)
        );
        assert_eq!(
            validate_io_exit(4, 1, u64::MAX - 1, 4096),
            Err(ExitGuardError::IoOffsetOverflow)
        );
    }

    #[test]
    fn mmio_exit_window_and_poison_rejection() {
        let base = 0xFE00_0000u64;
        let len = 0x1000u64;
        assert_eq!(validate_mmio_exit(base, 4, base, len), Ok(()));
        assert_eq!(validate_mmio_exit(base + len - 8, 8, base, len), Ok(()));
        assert_eq!(
            validate_mmio_exit(base + len - 4, 8, base, len),
            Err(ExitGuardError::MmioOutsideWindow)
        );
        assert_eq!(
            validate_mmio_exit(base - 4, 4, base, len),
            Err(ExitGuardError::MmioOutsideWindow)
        );
        assert_eq!(
            validate_mmio_exit(base, 3, base, len),
            Err(ExitGuardError::InvalidMmioLen)
        );
        assert_eq!(
            validate_mmio_exit(u64::MAX - 2, 4, 0, u64::MAX),
            Err(ExitGuardError::MmioAddrOverflow)
        );
        assert_eq!(
            validate_mmio_exit(0, 4, base, 0),
            Err(ExitGuardError::MmioOutsideWindow)
        );
        assert_eq!(
            check_mmio_read_u32(MMIO_POISON_U32),
            Err(ExitGuardError::HostDevicePoison)
        );
        assert_eq!(check_mmio_read_u32(0x1234_5678), Ok(0x1234_5678));
        assert_eq!(
            check_mmio_read_u64(MMIO_POISON_U64),
            Err(ExitGuardError::HostDevicePoison)
        );
        assert_eq!(check_mmio_read_u64(0xDEAD_BEEF), Ok(0xDEAD_BEEF));
    }
}
