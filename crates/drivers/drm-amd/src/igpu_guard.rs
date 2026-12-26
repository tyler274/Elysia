//! AMD Radeon 610M iGPU ring, doorbell, and MMIO poison guards (`DAB-1213`).

use crate::AmdError;

/// PCIe 32-bit MMIO all-ones poison read.
pub const AMD_MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// PCIe 64-bit MMIO all-ones poison read.
pub const AMD_MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Maximum allowed AMD doorbell register offset (4 KiB aperture).
pub const MAX_AMD_DOORBELL_OFFSET: u32 = 0x1000;
/// Maximum allowed single ring allocation size (1 MiB).
pub const MAX_AMD_RING_BYTES: u64 = 1 << 20;
/// Required ring base alignment (256 bytes).
pub const AMD_RING_ALIGN_BYTES: u64 = 256;

/// Rejects an all-ones 32-bit AMD MMIO poison read.
pub const fn check_amd_mmio_u32(val: u32) -> Result<u32, AmdError> {
    if val == AMD_MMIO_POISON_U32 {
        Err(AmdError::UnsupportedIp)
    } else {
        Ok(val)
    }
}

/// Rejects an all-ones 64-bit AMD MMIO poison read.
pub const fn check_amd_mmio_u64(val: u64) -> Result<u64, AmdError> {
    if val == AMD_MMIO_POISON_U64 {
        Err(AmdError::UnsupportedIp)
    } else {
        Ok(val)
    }
}

/// Validates Radeon 610M ring pointers and doorbell register offset against
/// poison values, non-power-of-two depths, out-of-range pointers, and misalignment.
pub const fn validate_amd_doorbell(
    ring_depth_dw: u32,
    rptr_dw: u32,
    wptr_dw: u32,
    doorbell_offset: u32,
) -> Result<(), AmdError> {
    if ring_depth_dw < 2 || !ring_depth_dw.is_power_of_two() {
        return Err(AmdError::InvalidRingSize);
    }
    if rptr_dw == AMD_MMIO_POISON_U32
        || wptr_dw == AMD_MMIO_POISON_U32
        || doorbell_offset == AMD_MMIO_POISON_U32
    {
        return Err(AmdError::UnsupportedIp);
    }
    if rptr_dw >= ring_depth_dw || wptr_dw >= ring_depth_dw {
        return Err(AmdError::InvalidCsChunk);
    }
    if (doorbell_offset & 3) != 0 || doorbell_offset >= MAX_AMD_DOORBELL_OFFSET {
        return Err(AmdError::InvalidCsChunk);
    }
    Ok(())
}

/// Validates an AMD ring aperture lies inside `[bar_base, bar_base + bar_len)`
/// with 256-byte alignment, bounded size, and zero poison/overflow.
pub const fn validate_amd_ring_window(
    ring_base: u64,
    ring_bytes: u64,
    bar_base: u64,
    bar_len: u64,
) -> Result<(), AmdError> {
    if ring_base == AMD_MMIO_POISON_U64
        || ring_bytes == AMD_MMIO_POISON_U64
        || bar_base == AMD_MMIO_POISON_U64
        || bar_len == AMD_MMIO_POISON_U64
    {
        return Err(AmdError::UnsupportedIp);
    }
    if ring_bytes == 0 || ring_bytes > MAX_AMD_RING_BYTES || bar_len == 0 {
        return Err(AmdError::InvalidRingSize);
    }
    if (ring_base & (AMD_RING_ALIGN_BYTES - 1)) != 0 {
        return Err(AmdError::InvalidRingSize);
    }
    let Some(bar_end) = bar_base.checked_add(bar_len) else {
        return Err(AmdError::InvalidRingSize);
    };
    let Some(ring_end) = ring_base.checked_add(ring_bytes) else {
        return Err(AmdError::InvalidRingSize);
    };
    if ring_base < bar_base || ring_end > bar_end {
        return Err(AmdError::InvalidCsChunk);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn igpu_doorbell_and_window_guards() {
        assert_eq!(
            check_amd_mmio_u32(AMD_MMIO_POISON_U32),
            Err(AmdError::UnsupportedIp)
        );
        assert_eq!(
            check_amd_mmio_u64(AMD_MMIO_POISON_U64),
            Err(AmdError::UnsupportedIp)
        );
        assert_eq!(validate_amd_doorbell(256, 0, 128, 0x08), Ok(()));
        assert_eq!(
            validate_amd_doorbell(256, 256, 0, 0x08),
            Err(AmdError::InvalidCsChunk)
        );
        assert_eq!(
            validate_amd_doorbell(256, 0, AMD_MMIO_POISON_U32, 0x08),
            Err(AmdError::UnsupportedIp)
        );
        assert_eq!(
            validate_amd_doorbell(256, 0, 4, MAX_AMD_DOORBELL_OFFSET),
            Err(AmdError::InvalidCsChunk)
        );
        assert_eq!(
            validate_amd_ring_window(0x10_0000, 4096, 0x10_0000, 0x1_0000),
            Ok(())
        );
        assert_eq!(
            validate_amd_ring_window(0x10_0010, 4096, 0x10_0000, 0x1_0000),
            Err(AmdError::InvalidRingSize)
        );
        assert_eq!(
            validate_amd_ring_window(0x10_F800, 4096, 0x10_0000, 0x1_0000),
            Err(AmdError::InvalidCsChunk)
        );
    }
}
