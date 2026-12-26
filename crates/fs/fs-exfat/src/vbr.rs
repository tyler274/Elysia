// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! exFAT Volume Boot Region (sectors 0..11) codec and rolling 32-bit checksum verifier.

use alloc::vec;
use alloc::vec::Vec;

use crate::ExfatError;

/// Standard 8-byte exFAT OEM identifier.
pub const EXFAT_OEM_ID: &[u8; 8] = b"EXFAT   ";

/// Number of sectors covered by one exFAT VBR region (0..=10 hashed, 11 holds checksums).
pub const VBR_REGION_SECTORS: usize = 12;

/// Maximum valid exFAT data cluster count (clusters `2..=0xFFFF_FFF6`, strictly below `FAT_BAD`).
pub const MAX_EXFAT_CLUSTER_COUNT: u32 = 0xFFFF_FFF5;

/// Computes the exact exFAT VBR rolling 32-bit checksum across `bytes`, skipping `VolumeFlags`
/// (offsets 106, 107) and `PercentInUse` (offset 112) as specified by the exFAT specification.
#[must_use]
pub fn compute_vbr_checksum(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    for (idx, &b) in bytes.iter().enumerate() {
        if idx == 106 || idx == 107 || idx == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    sum
}

/// Parsed exFAT Volume Boot Sector geometry (sector 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExfatVbr {
    /// Logical sector size shift (`9..=12` => `512..=4096` bytes).
    pub bytes_per_sector_shift: u8,
    /// Sectors per cluster shift (`bytes_per_sector_shift + this <= 25`).
    pub sectors_per_cluster_shift: u8,
    /// Number of FAT tables (`1` or `2`).
    pub number_of_fats: u8,
    /// Sector offset of the first FAT.
    pub fat_offset: u32,
    /// Length of each FAT in sectors.
    pub fat_length: u32,
    /// Sector offset of the cluster heap.
    pub cluster_heap_offset: u32,
    /// Total number of clusters in the cluster heap.
    pub cluster_count: u32,
    /// First cluster of the root directory (`>= 2`).
    pub first_cluster_of_root: u32,
    /// Volume serial number.
    pub volume_serial_number: u32,
    /// Volume flags (excluded from VBR checksum).
    pub volume_flags: u16,
    /// Percent in use (`0..=100` or `0xFF`, excluded from VBR checksum).
    pub percent_in_use: u8,
}

impl ExfatVbr {
    /// Constructs a validated exFAT VBR descriptor.
    pub fn new(
        bytes_per_sector_shift: u8,
        sectors_per_cluster_shift: u8,
        cluster_count: u32,
        volume_serial_number: u32,
    ) -> Result<Self, ExfatError> {
        if !(9..=12).contains(&bytes_per_sector_shift)
            || usize::from(bytes_per_sector_shift) + usize::from(sectors_per_cluster_shift) > 25
            || !(4..=MAX_EXFAT_CLUSTER_COUNT).contains(&cluster_count)
        {
            return Err(ExfatError::InvalidVbr);
        }
        let sector_size = 1u32 << bytes_per_sector_shift;
        let fat_offset = 24u32; // Main VBR (0..11) + Backup VBR (12..23)
        let fat_bytes = cluster_count
            .checked_add(2)
            .and_then(|n| n.checked_mul(4))
            .ok_or(ExfatError::Overflow)?;
        let fat_length = fat_bytes.div_ceil(sector_size).max(1);
        let cluster_heap_offset = fat_offset
            .checked_add(fat_length)
            .ok_or(ExfatError::Overflow)?;
        Ok(Self {
            bytes_per_sector_shift,
            sectors_per_cluster_shift,
            number_of_fats: 1,
            fat_offset,
            fat_length,
            cluster_heap_offset,
            cluster_count,
            first_cluster_of_root: 2,
            volume_serial_number,
            volume_flags: 0,
            percent_in_use: 0,
        })
    }

    /// Logical sector size in bytes.
    #[must_use]
    pub const fn sector_size(&self) -> usize {
        1usize << (self.bytes_per_sector_shift as usize)
    }

    /// Cluster size in bytes.
    #[must_use]
    pub const fn cluster_size(&self) -> usize {
        1usize
            << ((self.bytes_per_sector_shift as usize) + (self.sectors_per_cluster_shift as usize))
    }

    /// Encodes all 12 sectors of one exFAT VBR region, including repeated checksum sector 11.
    pub fn encode_region(&self) -> Result<Vec<u8>, ExfatError> {
        let sec = self.sector_size();
        let total = sec
            .checked_mul(VBR_REGION_SECTORS)
            .ok_or(ExfatError::Overflow)?;
        let mut buf = vec![0u8; total];

        // Sector 0: Boot Sector.
        buf[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        buf[3..11].copy_from_slice(EXFAT_OEM_ID);
        // MustBeZero bytes 11..64 are already zero.
        let volume_length = u64::from(self.cluster_heap_offset)
            + u64::from(self.cluster_count) * (1u64 << self.sectors_per_cluster_shift);
        buf[72..80].copy_from_slice(&volume_length.to_le_bytes());
        buf[80..84].copy_from_slice(&self.fat_offset.to_le_bytes());
        buf[84..88].copy_from_slice(&self.fat_length.to_le_bytes());
        buf[88..92].copy_from_slice(&self.cluster_heap_offset.to_le_bytes());
        buf[92..96].copy_from_slice(&self.cluster_count.to_le_bytes());
        buf[96..100].copy_from_slice(&self.first_cluster_of_root.to_le_bytes());
        buf[100..104].copy_from_slice(&self.volume_serial_number.to_le_bytes());
        buf[104..106].copy_from_slice(&0x0100u16.to_le_bytes()); // Revision 1.0
        buf[106..108].copy_from_slice(&self.volume_flags.to_le_bytes());
        buf[108] = self.bytes_per_sector_shift;
        buf[109] = self.sectors_per_cluster_shift;
        buf[110] = self.number_of_fats;
        buf[111] = 0x80; // DriveSelect
        buf[112] = self.percent_in_use;
        buf[510] = 0x55;
        buf[511] = 0xAA;

        // Extended Boot Sectors 1..=8 carry trailing 0x0000AA55 signature.
        for s in 1..=8 {
            let end = (s + 1) * sec;
            buf[end - 4..end].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
        }

        // Compute rolling checksum over sectors 0..11 and repeat across sector 11.
        let sum = compute_vbr_checksum(&buf[..sec * 11]);
        let sum_bytes = sum.to_le_bytes();
        let sum_off = sec * 11;
        for chunk in buf[sum_off..total].as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&sum_bytes);
        }
        Ok(buf)
    }

    /// Parses and validates a 12-sector exFAT VBR region, including exact checksum verification.
    pub fn parse_region(buf: &[u8]) -> Result<Self, ExfatError> {
        if buf.len() < 512 {
            return Err(ExfatError::BufferTooShort);
        }
        if &buf[3..11] != EXFAT_OEM_ID || buf[510] != 0x55 || buf[511] != 0xAA {
            return Err(ExfatError::InvalidVbr);
        }
        if buf[11..64].iter().any(|&b| b != 0) {
            return Err(ExfatError::InvalidVbr);
        }
        let bps_shift = buf[108];
        let spc_shift = buf[109];
        if !(9..=12).contains(&bps_shift) || usize::from(bps_shift) + usize::from(spc_shift) > 25 {
            return Err(ExfatError::InvalidVbr);
        }
        let sec = 1usize << usize::from(bps_shift);
        let region_len = sec
            .checked_mul(VBR_REGION_SECTORS)
            .ok_or(ExfatError::Overflow)?;
        if buf.len() < region_len {
            return Err(ExfatError::BufferTooShort);
        }

        let expected = compute_vbr_checksum(&buf[..sec * 11]);
        let sum_off = sec * 11;
        for chunk in buf[sum_off..region_len].as_chunks::<4>().0 {
            if u32::from_le_bytes(*chunk) != expected {
                return Err(ExfatError::VbrChecksumMismatch);
            }
        }

        let volume_length = u64::from_le_bytes([
            buf[72], buf[73], buf[74], buf[75], buf[76], buf[77], buf[78], buf[79],
        ]);
        let fat_offset = u32::from_le_bytes([buf[80], buf[81], buf[82], buf[83]]);
        let fat_length = u32::from_le_bytes([buf[84], buf[85], buf[86], buf[87]]);
        let cluster_heap_offset = u32::from_le_bytes([buf[88], buf[89], buf[90], buf[91]]);
        let cluster_count = u32::from_le_bytes([buf[92], buf[93], buf[94], buf[95]]);
        let first_cluster_of_root = u32::from_le_bytes([buf[96], buf[97], buf[98], buf[99]]);
        let volume_serial_number = u32::from_le_bytes([buf[100], buf[101], buf[102], buf[103]]);
        let volume_flags = u16::from_le_bytes([buf[106], buf[107]]);
        let number_of_fats = buf[110];
        let percent_in_use = buf[112];

        if number_of_fats == 0
            || number_of_fats > 2
            || !(2..=MAX_EXFAT_CLUSTER_COUNT).contains(&cluster_count)
            || fat_offset < 24
            || fat_length == 0
        {
            return Err(ExfatError::InvalidVbr);
        }
        // Checked addition prevents u32 wraparound when cluster_count is 0xFFFF_FFFE/0xFFFF_FFFF (CWE-190).
        let end_cluster = cluster_count.checked_add(2).ok_or(ExfatError::Overflow)?;
        if first_cluster_of_root < 2 || first_cluster_of_root >= end_cluster {
            return Err(ExfatError::InvalidVbr);
        }
        let total_fat_sectors = fat_length
            .checked_mul(u32::from(number_of_fats))
            .ok_or(ExfatError::Overflow)?;
        let fat_end = fat_offset
            .checked_add(total_fat_sectors)
            .ok_or(ExfatError::Overflow)?;
        if fat_end > cluster_heap_offset {
            return Err(ExfatError::InvalidVbr);
        }
        let heap_sectors = u64::from(cluster_count)
            .checked_mul(1u64 << spc_shift)
            .ok_or(ExfatError::Overflow)?;
        let needed_sectors = u64::from(cluster_heap_offset)
            .checked_add(heap_sectors)
            .ok_or(ExfatError::Overflow)?;
        if volume_length == u64::MAX || volume_length < needed_sectors {
            return Err(ExfatError::InvalidVbr);
        }

        Ok(Self {
            bytes_per_sector_shift: bps_shift,
            sectors_per_cluster_shift: spc_shift,
            number_of_fats,
            fat_offset,
            fat_length,
            cluster_heap_offset,
            cluster_count,
            first_cluster_of_root,
            volume_serial_number,
            volume_flags,
            percent_in_use,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vbr_rejects_cluster_count_overflow_and_fat_overlap() {
        let vbr = ExfatVbr::new(9, 0, 16, 0x1234).unwrap();
        let mut raw = vbr.encode_region().unwrap();
        assert!(ExfatVbr::parse_region(&raw).is_ok());

        // Poison cluster_count == 0xFFFF_FFFF must not wrap cluster_count + 2 (CWE-190).
        raw[92..96].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let sum = compute_vbr_checksum(&raw[..512 * 11]).to_le_bytes();
        for chunk in raw[512 * 11..512 * 12].as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&sum);
        }
        assert_eq!(ExfatVbr::parse_region(&raw), Err(ExfatError::InvalidVbr));

        // Overlapping FAT and cluster heap must fail closed.
        let mut raw2 = vbr.encode_region().unwrap();
        raw2[88..92].copy_from_slice(&24u32.to_le_bytes());
        let sum2 = compute_vbr_checksum(&raw2[..512 * 11]).to_le_bytes();
        for chunk in raw2[512 * 11..512 * 12].as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&sum2);
        }
        assert_eq!(ExfatVbr::parse_region(&raw2), Err(ExfatError::InvalidVbr));

        // Constructor rejects cluster_count colliding with FAT_BAD/FAT_EOC.
        assert_eq!(
            ExfatVbr::new(9, 0, MAX_EXFAT_CLUSTER_COUNT + 1, 1),
            Err(ExfatError::InvalidVbr)
        );
    }
}
