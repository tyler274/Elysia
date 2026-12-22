//! GSP firmware ELF header/signature validation (`gsp_tu10x`, `gsp_ga10x`, `gsp_gb20x`)
//! and WPR2 VRAM layout validation.

use crate::gsp_rpc::GpuArch;

/// ELF magic bytes (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
/// Minimum 64-bit ELF header size in bytes.
pub const ELF64_HEADER_BYTES: usize = 64;
/// Required WPR2 VRAM region alignment (128 KiB).
pub const WPR2_ALIGN_BYTES: u64 = 128 * 1024;

/// GSP firmware image family matching NVIDIA firmware bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspFirmwareKind {
    /// `gsp_tu10x.bin` (Turing).
    Tu10x,
    /// `gsp_ga10x.bin` (Ampere and Ada `AD102`).
    Ga10x,
    /// `gsp_gb20x.bin` (Blackwell `GB202`).
    Gb20x,
}

impl GspFirmwareKind {
    /// Returns the expected firmware bundle for a given [`GpuArch`].
    #[must_use]
    pub const fn expected_for_arch(arch: GpuArch) -> Self {
        match arch {
            GpuArch::Turing => Self::Tu10x,
            GpuArch::Ampere | GpuArch::Ada => Self::Ga10x,
            GpuArch::Blackwell => Self::Gb20x,
        }
    }
}

/// Errors produced by firmware or WPR2 validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareError {
    /// Firmware bundle does not match the target GPU architecture.
    ArchMismatch,
    /// Image is shorter than a 64-byte ELF64 header.
    TruncatedHeader,
    /// Missing ELF magic bytes or unsupported class/endianness.
    InvalidElfHeader,
    /// Signature slice is empty or out of bounds.
    InvalidSignatureBounds,
    /// Cryptographic signature check did not pass.
    SignatureUnverified,
    /// WPR2 region is unaligned, empty, inverted, or overflows VRAM.
    InvalidWpr2Layout,
    /// Internal WPR2 sub-regions overlap.
    Wpr2Overlap,
}

/// Validates a GSP firmware ELF64 image header, architecture match, and signature bounds.
pub const fn validate_firmware_image(
    arch: GpuArch,
    firmware_kind: GspFirmwareKind,
    image: &[u8],
    sig_offset: usize,
    sig_len: usize,
    sig_verified: bool,
) -> Result<(), FirmwareError> {
    let expected = GspFirmwareKind::expected_for_arch(arch);
    if !matches!(
        (expected, firmware_kind),
        (GspFirmwareKind::Tu10x, GspFirmwareKind::Tu10x)
            | (GspFirmwareKind::Ga10x, GspFirmwareKind::Ga10x)
            | (GspFirmwareKind::Gb20x, GspFirmwareKind::Gb20x)
    ) {
        return Err(FirmwareError::ArchMismatch);
    }
    if image.len() < ELF64_HEADER_BYTES {
        return Err(FirmwareError::TruncatedHeader);
    }
    if image[0] != ELF_MAGIC[0]
        || image[1] != ELF_MAGIC[1]
        || image[2] != ELF_MAGIC[2]
        || image[3] != ELF_MAGIC[3]
        || image[4] != 2 // ELFCLASS64
        || image[5] != 1
    // ELFDATA2LSB
    {
        return Err(FirmwareError::InvalidElfHeader);
    }
    if sig_len == 0 {
        return Err(FirmwareError::InvalidSignatureBounds);
    }
    let Some(sig_end) = sig_offset.checked_add(sig_len) else {
        return Err(FirmwareError::InvalidSignatureBounds);
    };
    if sig_end > image.len() {
        return Err(FirmwareError::InvalidSignatureBounds);
    }
    if !sig_verified {
        return Err(FirmwareError::SignatureUnverified);
    }
    Ok(())
}

/// Validated WPR2 (Write-Protected Region 2) VRAM layout descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wpr2Layout {
    /// Total VRAM bytes available on the GPU.
    pub vram_bytes: u64,
    /// WPR2 start offset in VRAM (128 KiB aligned).
    pub wpr2_start: u64,
    /// WPR2 exclusive end offset in VRAM (128 KiB aligned).
    pub wpr2_end: u64,
    /// FRTS metadata start offset inside WPR2.
    pub frts_offset: u64,
    /// FRTS metadata size.
    pub frts_size: u64,
    /// Bootloader ELF start offset inside WPR2.
    pub boot_offset: u64,
    /// Bootloader ELF size.
    pub boot_size: u64,
    /// GSP heap start offset inside WPR2.
    pub heap_offset: u64,
    /// GSP heap size.
    pub heap_size: u64,
}

const fn region_inside_and_aligned(
    start: u64,
    size: u64,
    lo: u64,
    hi: u64,
) -> Result<u64, FirmwareError> {
    let mask = WPR2_ALIGN_BYTES - 1;
    if size == 0 || (start & mask) != 0 || (size & mask) != 0 {
        return Err(FirmwareError::InvalidWpr2Layout);
    }
    let Some(end) = start.checked_add(size) else {
        return Err(FirmwareError::InvalidWpr2Layout);
    };
    if start < lo || end > hi {
        return Err(FirmwareError::InvalidWpr2Layout);
    }
    Ok(end)
}

const fn regions_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

impl Wpr2Layout {
    /// Validates alignment, VRAM containment, and strict pairwise non-overlap.
    pub const fn validate(&self) -> Result<(), FirmwareError> {
        let mask = WPR2_ALIGN_BYTES - 1;
        if self.wpr2_start >= self.wpr2_end
            || (self.wpr2_start & mask) != 0
            || (self.wpr2_end & mask) != 0
            || self.wpr2_end > self.vram_bytes
        {
            return Err(FirmwareError::InvalidWpr2Layout);
        }
        let frts_end = match region_inside_and_aligned(
            self.frts_offset,
            self.frts_size,
            self.wpr2_start,
            self.wpr2_end,
        ) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let boot_end = match region_inside_and_aligned(
            self.boot_offset,
            self.boot_size,
            self.wpr2_start,
            self.wpr2_end,
        ) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let heap_end = match region_inside_and_aligned(
            self.heap_offset,
            self.heap_size,
            self.wpr2_start,
            self.wpr2_end,
        ) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if regions_overlap(self.frts_offset, frts_end, self.boot_offset, boot_end)
            || regions_overlap(self.frts_offset, frts_end, self.heap_offset, heap_end)
            || regions_overlap(self.boot_offset, boot_end, self.heap_offset, heap_end)
        {
            return Err(FirmwareError::Wpr2Overlap);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_gb202_firmware_and_rejects_arch_mismatch() {
        let mut elf = [0u8; 128];
        elf[..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = 2;
        elf[5] = 1;
        assert_eq!(
            validate_firmware_image(
                GpuArch::Blackwell,
                GspFirmwareKind::Gb20x,
                &elf,
                64,
                32,
                true
            ),
            Ok(())
        );
        assert_eq!(
            validate_firmware_image(
                GpuArch::Blackwell,
                GspFirmwareKind::Ga10x,
                &elf,
                64,
                32,
                true
            ),
            Err(FirmwareError::ArchMismatch)
        );
        assert_eq!(
            validate_firmware_image(GpuArch::Ada, GspFirmwareKind::Ga10x, &elf, 64, 32, false),
            Err(FirmwareError::SignatureUnverified)
        );
        assert_eq!(
            validate_firmware_image(GpuArch::Ada, GspFirmwareKind::Ga10x, &elf, 100, 64, true),
            Err(FirmwareError::InvalidSignatureBounds)
        );
    }

    #[test]
    fn validates_wpr2_layout_and_rejects_overlap() {
        let layout = Wpr2Layout {
            vram_bytes: 24u64 << 30,
            wpr2_start: 23u64 << 30,
            wpr2_end: (23u64 << 30) + (256 << 20),
            frts_offset: 23u64 << 30,
            frts_size: 1 << 20,
            boot_offset: (23u64 << 30) + (1 << 20),
            boot_size: 2 << 20,
            heap_offset: (23u64 << 30) + (4 << 20),
            heap_size: 128 << 20,
        };
        assert_eq!(layout.validate(), Ok(()));
        let mut ov = layout;
        ov.boot_offset = ov.frts_offset;
        assert_eq!(ov.validate(), Err(FirmwareError::Wpr2Overlap));
    }
}
