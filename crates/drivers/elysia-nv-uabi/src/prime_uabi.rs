//! AD102 PRIME `dma-buf` export UABI envelope and poison guard (`DAB-371`, `DAB-1213`).

/// Maximum supported NVIDIA minor node index (`/dev/nvidia0..=7`).
pub const MAX_NV_MINOR: u32 = 7;
/// `DRM_CLOEXEC | DRM_RDWR` allowed export flag mask.
pub const PRIME_EXPORT_VALID_FLAGS: u32 = 0x0008_0002;
/// PCIe 32-bit all-ones poison read.
pub const NV_UABI_POISON_U32: u32 = 0xFFFF_FFFF;

/// Validation errors for AD102 PRIME export UABI envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimeUabiError {
    /// Device minor index out of range.
    InvalidMinor,
    /// Unknown or forbidden export flags.
    InvalidFlags,
    /// All-ones BAR/MMIO poison status read observed.
    DevicePoisoned,
}

/// Validates a PRIME export UABI envelope fail-closed.
pub const fn validate_prime_export_ioctl(
    dev_minor: u32,
    flags: u32,
    bar_status_u32: u32,
) -> Result<(), PrimeUabiError> {
    if bar_status_u32 == NV_UABI_POISON_U32 {
        return Err(PrimeUabiError::DevicePoisoned);
    }
    if dev_minor > MAX_NV_MINOR {
        return Err(PrimeUabiError::InvalidMinor);
    }
    if (flags & !PRIME_EXPORT_VALID_FLAGS) != 0 {
        return Err(PrimeUabiError::InvalidFlags);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prime_uabi_validates_minor_flags_and_poison() {
        assert_eq!(
            validate_prime_export_ioctl(0, PRIME_EXPORT_VALID_FLAGS, 1),
            Ok(())
        );
        assert_eq!(
            validate_prime_export_ioctl(8, 0, 1),
            Err(PrimeUabiError::InvalidMinor)
        );
        assert_eq!(
            validate_prime_export_ioctl(0, 1, 1),
            Err(PrimeUabiError::InvalidFlags)
        );
        assert_eq!(
            validate_prime_export_ioctl(0, 0, NV_UABI_POISON_U32),
            Err(PrimeUabiError::DevicePoisoned)
        );
    }
}
