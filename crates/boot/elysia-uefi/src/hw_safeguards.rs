//! Hostile-firmware and hardware-fault safeguards for `elysia-uefi`
//! (`DAB-1297`, `DAB-1213`).
//!
//! Validates UEFI memory map ranges (overflow, alignment, poison physical base,
//! pairwise overlap), GOP framebuffer geometry, ACPI RSDP v2 headers/checksums,
//! and SMBIOS 3.0 entry points before the kernel trusts firmware tables.

use crate::HvmMemmapEntry;

/// PCIe/MMIO 64-bit all-ones poison value.
pub const UEFI_MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// PCIe/MMIO 32-bit all-ones poison value.
pub const UEFI_MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// Standard UEFI page size (4 KiB).
pub const UEFI_PAGE_SIZE: u64 = 4096;
/// Maximum allowed GOP horizontal or vertical dimension in pixels.
pub const UEFI_MAX_GOP_DIM: u32 = 16_384;
/// Maximum allowed GOP framebuffer span in bytes (512 MiB).
pub const UEFI_MAX_GOP_FB_BYTES: u64 = 536_870_912;
/// Maximum allowed ACPI RSDP/table length in bytes (64 MiB).
pub const UEFI_MAX_ACPI_TABLE_BYTES: u32 = 67_108_864;
/// Maximum allowed SMBIOS 3.0 table length in bytes (16 MiB).
pub const UEFI_MAX_SMBIOS_BYTES: u32 = 16_777_216;

/// Error returned when a firmware-supplied descriptor or table is hostile or corrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UefiSafeguardError {
    /// Physical base or length carried an all-ones poison sentinel.
    PoisonedAddress,
    /// Address or size arithmetic overflowed `u64`.
    Overflow,
    /// Physical base was not 4 KiB page-aligned.
    InvalidAlignment,
    /// Table length, dimension, magic, or revision was out of bounds.
    InvalidBounds,
    /// Two memory map regions overlapped.
    OverlappingRegion,
    /// Header checksum verification failed.
    BadChecksum,
}

/// Validates a UEFI physical range `[base, base + num_pages * 4096)`.
///
/// Rejects `0xFFFF_FFFF_FFFF_FFFF` poison bases/counts, zero pages, unaligned
/// bases, `num_pages * 4096` overflow, and `base + size` overflow.
pub const fn validate_uefi_phys_range(
    base: u64,
    num_pages: u64,
) -> Result<u64, UefiSafeguardError> {
    if base == UEFI_MMIO_POISON_U64 || num_pages == UEFI_MMIO_POISON_U64 {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if num_pages == 0 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if (base & (UEFI_PAGE_SIZE - 1)) != 0 {
        return Err(UefiSafeguardError::InvalidAlignment);
    }
    let Some(size) = num_pages.checked_mul(UEFI_PAGE_SIZE) else {
        return Err(UefiSafeguardError::Overflow);
    };
    if base.checked_add(size).is_none() {
        return Err(UefiSafeguardError::Overflow);
    }
    Ok(size)
}

/// Verifies that every entry in `entries` is non-poisoned, non-empty,
/// overflow-free, and pairwise non-overlapping (handles unsorted slices).
pub fn validate_uefi_mmap_non_overlapping(
    entries: &[HvmMemmapEntry],
) -> Result<(), UefiSafeguardError> {
    for (i, a) in entries.iter().enumerate() {
        if a.addr == UEFI_MMIO_POISON_U64 || a.size == UEFI_MMIO_POISON_U64 {
            return Err(UefiSafeguardError::PoisonedAddress);
        }
        if a.size == 0 {
            return Err(UefiSafeguardError::InvalidBounds);
        }
        let a_end = a
            .addr
            .checked_add(a.size)
            .ok_or(UefiSafeguardError::Overflow)?;
        for b in &entries[i + 1..] {
            if b.addr == UEFI_MMIO_POISON_U64 || b.size == UEFI_MMIO_POISON_U64 {
                return Err(UefiSafeguardError::PoisonedAddress);
            }
            if b.size == 0 {
                return Err(UefiSafeguardError::InvalidBounds);
            }
            let b_end = b
                .addr
                .checked_add(b.size)
                .ok_or(UefiSafeguardError::Overflow)?;
            if a.addr < b_end && b.addr < a_end {
                return Err(UefiSafeguardError::OverlappingRegion);
            }
        }
    }
    Ok(())
}

/// Validates a UEFI GOP framebuffer descriptor against bounds, poison, and overflow.
pub const fn validate_gop_framebuffer(
    fb_base: u64,
    fb_size: u64,
    width: u32,
    height: u32,
    pixels_per_scan_line: u32,
    bytes_per_pixel: u32,
) -> Result<u64, UefiSafeguardError> {
    if fb_base == 0 || width == 0 || height == 0 || bytes_per_pixel == 0 || bytes_per_pixel > 8 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if fb_base == UEFI_MMIO_POISON_U64 || fb_size == UEFI_MMIO_POISON_U64 {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if width == UEFI_MMIO_POISON_U32
        || height == UEFI_MMIO_POISON_U32
        || pixels_per_scan_line == UEFI_MMIO_POISON_U32
    {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if width > UEFI_MAX_GOP_DIM || height > UEFI_MAX_GOP_DIM || pixels_per_scan_line < width {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if pixels_per_scan_line > UEFI_MAX_GOP_DIM * 2 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if fb_size == 0 || fb_size > UEFI_MAX_GOP_FB_BYTES {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    let Some(stride_bytes) = (pixels_per_scan_line as u64).checked_mul(bytes_per_pixel as u64)
    else {
        return Err(UefiSafeguardError::Overflow);
    };
    let Some(needed_bytes) = stride_bytes.checked_mul(height as u64) else {
        return Err(UefiSafeguardError::Overflow);
    };
    if needed_bytes > fb_size {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if fb_base.checked_add(fb_size).is_none() {
        return Err(UefiSafeguardError::Overflow);
    }
    Ok(needed_bytes)
}

fn byte_sum_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc = acc.wrapping_add(b);
    }
    acc == 0
}

/// Validates an ACPI 1.0/2.0+ RSDP header, checksums, and XSDT physical base.
///
/// Returns the validated XSDT address (ACPI 2.0+) or RSDT address (ACPI 1.0).
pub fn validate_acpi_rsdp(rsdp_base: u64, rsdp_bytes: &[u8]) -> Result<u64, UefiSafeguardError> {
    if rsdp_base == UEFI_MMIO_POISON_U64 {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if rsdp_base == 0 || rsdp_bytes.len() < 20 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if &rsdp_bytes[0..8] != b"RSD PTR " {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if !byte_sum_zero(&rsdp_bytes[0..20]) {
        return Err(UefiSafeguardError::BadChecksum);
    }
    let revision = rsdp_bytes[15];
    if revision < 2 {
        let rsdt = u32::from_le_bytes([
            rsdp_bytes[16],
            rsdp_bytes[17],
            rsdp_bytes[18],
            rsdp_bytes[19],
        ]);
        if rsdt == UEFI_MMIO_POISON_U32 {
            return Err(UefiSafeguardError::PoisonedAddress);
        }
        if rsdt == 0 {
            return Err(UefiSafeguardError::InvalidBounds);
        }
        return Ok(u64::from(rsdt));
    }
    if rsdp_bytes.len() < 36 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    let length = u32::from_le_bytes([
        rsdp_bytes[20],
        rsdp_bytes[21],
        rsdp_bytes[22],
        rsdp_bytes[23],
    ]);
    if !(36..=UEFI_MAX_ACPI_TABLE_BYTES).contains(&length) || (length as usize) > rsdp_bytes.len() {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if !byte_sum_zero(&rsdp_bytes[..length as usize]) {
        return Err(UefiSafeguardError::BadChecksum);
    }
    let xsdt = u64::from_le_bytes([
        rsdp_bytes[24],
        rsdp_bytes[25],
        rsdp_bytes[26],
        rsdp_bytes[27],
        rsdp_bytes[28],
        rsdp_bytes[29],
        rsdp_bytes[30],
        rsdp_bytes[31],
    ]);
    if xsdt == UEFI_MMIO_POISON_U64 {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if xsdt == 0 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    Ok(xsdt)
}

/// Validates an SMBIOS 3.0 64-bit entry point structure and its table span.
pub fn validate_smbios3_entry(
    smbios_base: u64,
    ep_bytes: &[u8],
) -> Result<u64, UefiSafeguardError> {
    if smbios_base == UEFI_MMIO_POISON_U64 {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if smbios_base == 0 || ep_bytes.len() < 24 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if &ep_bytes[0..5] != b"_SM3_" {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    let ep_len = ep_bytes[6] as usize;
    if ep_len < 24 || ep_len > ep_bytes.len() {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if !byte_sum_zero(&ep_bytes[..ep_len]) {
        return Err(UefiSafeguardError::BadChecksum);
    }
    let table_max_size =
        u32::from_le_bytes([ep_bytes[12], ep_bytes[13], ep_bytes[14], ep_bytes[15]]);
    if table_max_size == UEFI_MMIO_POISON_U32 {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if table_max_size == 0 || table_max_size > UEFI_MAX_SMBIOS_BYTES {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    let table_addr = u64::from_le_bytes([
        ep_bytes[16],
        ep_bytes[17],
        ep_bytes[18],
        ep_bytes[19],
        ep_bytes[20],
        ep_bytes[21],
        ep_bytes[22],
        ep_bytes[23],
    ]);
    if table_addr == UEFI_MMIO_POISON_U64 {
        return Err(UefiSafeguardError::PoisonedAddress);
    }
    if table_addr == 0 {
        return Err(UefiSafeguardError::InvalidBounds);
    }
    if table_addr.checked_add(u64::from(table_max_size)).is_none() {
        return Err(UefiSafeguardError::Overflow);
    }
    Ok(table_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HVM_MEMMAP_TYPE_RAM;

    #[test]
    fn uefi_phys_range_and_mmap_overlap_safeguards() {
        assert_eq!(validate_uefi_phys_range(0x10_0000, 16), Ok(65_536));
        assert_eq!(
            validate_uefi_phys_range(UEFI_MMIO_POISON_U64, 1),
            Err(UefiSafeguardError::PoisonedAddress)
        );
        assert_eq!(
            validate_uefi_phys_range(0x10_0000, UEFI_MMIO_POISON_U64),
            Err(UefiSafeguardError::PoisonedAddress)
        );
        assert_eq!(
            validate_uefi_phys_range(0x10_0001, 1),
            Err(UefiSafeguardError::InvalidAlignment)
        );
        assert_eq!(
            validate_uefi_phys_range(0x10_0000, u64::MAX / 4096 + 1),
            Err(UefiSafeguardError::Overflow)
        );
        assert_eq!(
            validate_uefi_phys_range(u64::MAX - 4095, 2),
            Err(UefiSafeguardError::Overflow)
        );

        let disjoint = [
            HvmMemmapEntry {
                addr: 0x20_0000,
                size: 0x10_0000,
                entry_type: HVM_MEMMAP_TYPE_RAM,
                reserved: 0,
            },
            HvmMemmapEntry {
                addr: 0x10_0000,
                size: 0x10_0000,
                entry_type: HVM_MEMMAP_TYPE_RAM,
                reserved: 0,
            },
        ];
        assert_eq!(validate_uefi_mmap_non_overlapping(&disjoint), Ok(()));

        let overlapping = [
            HvmMemmapEntry {
                addr: 0x10_0000,
                size: 0x20_0000,
                entry_type: HVM_MEMMAP_TYPE_RAM,
                reserved: 0,
            },
            HvmMemmapEntry {
                addr: 0x25_0000,
                size: 0x10_0000,
                entry_type: HVM_MEMMAP_TYPE_RAM,
                reserved: 0,
            },
        ];
        assert_eq!(
            validate_uefi_mmap_non_overlapping(&overlapping),
            Err(UefiSafeguardError::OverlappingRegion)
        );
    }

    #[test]
    fn uefi_gop_acpi_and_smbios_safeguards() {
        assert_eq!(
            validate_gop_framebuffer(0xE000_0000, 1920 * 1080 * 4, 1920, 1080, 1920, 4),
            Ok(1920 * 1080 * 4)
        );
        assert_eq!(
            validate_gop_framebuffer(UEFI_MMIO_POISON_U64, 4096, 10, 10, 10, 4),
            Err(UefiSafeguardError::PoisonedAddress)
        );
        assert_eq!(
            validate_gop_framebuffer(0xE000_0000, 100, 1920, 1080, 1920, 4),
            Err(UefiSafeguardError::InvalidBounds)
        );
        assert_eq!(
            validate_gop_framebuffer(0xE000_0000, 4096, 100, 100, 50, 4),
            Err(UefiSafeguardError::InvalidBounds)
        );

        let mut rsdp = [0u8; 36];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[15] = 2; // ACPI 2.0
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&0x7FFE_0000u64.to_le_bytes());
        let sum20: u8 = rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        rsdp[8] = 0u8.wrapping_sub(sum20);
        let sum36: u8 = rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        rsdp[32] = 0u8.wrapping_sub(sum36);
        assert_eq!(validate_acpi_rsdp(0xF0000, &rsdp), Ok(0x7FFE_0000));
        rsdp[35] ^= 1;
        assert_eq!(
            validate_acpi_rsdp(0xF0000, &rsdp),
            Err(UefiSafeguardError::BadChecksum)
        );

        let mut sm3 = [0u8; 24];
        sm3[0..5].copy_from_slice(b"_SM3_");
        sm3[6] = 24;
        sm3[12..16].copy_from_slice(&4096u32.to_le_bytes());
        sm3[16..24].copy_from_slice(&0x7FFD_0000u64.to_le_bytes());
        let s: u8 = sm3.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        sm3[5] = 0u8.wrapping_sub(s);
        assert_eq!(validate_smbios3_entry(0xF1000, &sm3), Ok(0x7FFD_0000));
        sm3[16..24].copy_from_slice(&UEFI_MMIO_POISON_U64.to_le_bytes());
        let s2: u8 = sm3.iter().enumerate().fold(
            0u8,
            |a, (i, &b)| {
                if i == 5 { a } else { a.wrapping_add(b) }
            },
        );
        sm3[5] = 0u8.wrapping_sub(s2);
        assert_eq!(
            validate_smbios3_entry(0xF1000, &sm3),
            Err(UefiSafeguardError::PoisonedAddress)
        );
    }
}
