//! BAR0/BAR1 VRAM aperture and PAT WC/UC mapping descriptor verifier.

use linuxkpi::mmio::BarCacheMode;

use crate::nv_state::MIN_BAR0_BYTES;

/// Minimum expected `BAR1` VRAM aperture (256 MiB; ReBAR GPUs advertise 16-32 GiB).
pub const MIN_BAR1_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum required page alignment for PCIe BAR PAT mappings (4 KiB).
pub const MIN_BAR_ALIGN_BYTES: u64 = 4096;

/// PCIe BAR aperture classification for NVIDIA GPUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarApertureKind {
    /// Control/register MMIO window (strictly `Uncached`).
    Bar0Mmio,
    /// Framebuffer/VRAM aperture (`WriteCombining` preferred, `Uncached` permitted).
    Bar1Vram,
    /// Instance memory window (`WriteCombining` or `Uncached`).
    Bar2Instance,
}

/// Errors produced by BAR/PAT mapping verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarPatError {
    /// Size is zero or below the minimum required aperture size.
    InvalidSize,
    /// Base address + size overflows `u64`.
    AddressOverflow,
    /// Alignment is not a power of two `>= 4096`, or base/size are misaligned.
    Misaligned,
    /// PAT cache mode violates hardware safety policy (e.g. WB/WC on BAR0 MMIO).
    InvalidCacheMode,
    /// Two BAR apertures overlap in physical address space.
    ApertureOverlap,
}

/// Descriptor for a single PCIe BAR aperture and its PAT cache mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarMappingDesc {
    /// Aperture kind.
    pub kind: BarApertureKind,
    /// Physical base address.
    pub phys_base: u64,
    /// Aperture byte length.
    pub size_bytes: u64,
    /// Requested PAT cache mode.
    pub cache_mode: BarCacheMode,
    /// Required power-of-two alignment in bytes (`>= 4096`).
    pub align_bytes: u64,
}

impl BarMappingDesc {
    /// Validates alignment, bounds overflow, minimum size, and PAT cache policy.
    pub const fn validate(&self) -> Result<u64, BarPatError> {
        if self.size_bytes == 0 {
            return Err(BarPatError::InvalidSize);
        }
        if self.align_bytes < MIN_BAR_ALIGN_BYTES || !self.align_bytes.is_power_of_two() {
            return Err(BarPatError::Misaligned);
        }
        let mask = self.align_bytes - 1;
        if (self.phys_base & mask) != 0 || (self.size_bytes & mask) != 0 {
            return Err(BarPatError::Misaligned);
        }
        let Some(end) = self.phys_base.checked_add(self.size_bytes) else {
            return Err(BarPatError::AddressOverflow);
        };
        match self.kind {
            BarApertureKind::Bar0Mmio => {
                if self.size_bytes < MIN_BAR0_BYTES {
                    return Err(BarPatError::InvalidSize);
                }
                if !matches!(self.cache_mode, BarCacheMode::Uncached) {
                    return Err(BarPatError::InvalidCacheMode);
                }
            }
            BarApertureKind::Bar1Vram => {
                if self.size_bytes < MIN_BAR1_BYTES {
                    return Err(BarPatError::InvalidSize);
                }
                if !matches!(
                    self.cache_mode,
                    BarCacheMode::WriteCombining | BarCacheMode::Uncached
                ) {
                    return Err(BarPatError::InvalidCacheMode);
                }
            }
            BarApertureKind::Bar2Instance => {
                if !matches!(
                    self.cache_mode,
                    BarCacheMode::WriteCombining | BarCacheMode::Uncached
                ) {
                    return Err(BarPatError::InvalidCacheMode);
                }
            }
        }
        Ok(end)
    }
}

/// Validates two BAR descriptors and rejects any physical address overlap.
pub const fn validate_bar_pair_non_overlapping(
    a: &BarMappingDesc,
    b: &BarMappingDesc,
) -> Result<(), BarPatError> {
    let a_end = match a.validate() {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let b_end = match b.validate() {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if a.phys_base < b_end && b.phys_base < a_end {
        return Err(BarPatError::ApertureOverlap);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_pat_accepts_valid_gb202_rebar_and_rejects_bad_pat_or_overlap() {
        let bar0 = BarMappingDesc {
            kind: BarApertureKind::Bar0Mmio,
            phys_base: 0xFC00_0000,
            size_bytes: 16 << 20,
            cache_mode: BarCacheMode::Uncached,
            align_bytes: MIN_BAR_ALIGN_BYTES,
        };
        let bar1 = BarMappingDesc {
            kind: BarApertureKind::Bar1Vram,
            phys_base: 0x60_0000_0000,
            size_bytes: 32u64 << 30,
            cache_mode: BarCacheMode::WriteCombining,
            align_bytes: MIN_BAR_ALIGN_BYTES,
        };
        assert_eq!(validate_bar_pair_non_overlapping(&bar0, &bar1), Ok(()));

        // BAR0 must never be WriteCombining.
        let mut bad_bar0 = bar0;
        bad_bar0.cache_mode = BarCacheMode::WriteCombining;
        assert_eq!(bad_bar0.validate(), Err(BarPatError::InvalidCacheMode));

        // Overlapping BAR1 must be rejected.
        let mut overlap = bar1;
        overlap.phys_base = 0xFC80_0000;
        assert_eq!(
            validate_bar_pair_non_overlapping(&bar0, &overlap),
            Err(BarPatError::ApertureOverlap)
        );
    }
}
