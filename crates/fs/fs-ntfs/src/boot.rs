// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! NTFS Volume Boot Record (sector 0) codec and geometry validator.

use crate::NtfsError;

/// Standard 8-byte NTFS OEM identifier.
pub const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";

/// Size of an NTFS boot sector on disk.
pub const NTFS_BOOT_SECTOR_SIZE: usize = 512;

/// All-ones 64-bit bus/media poison marker (`DAB-1213`).
pub const NTFS_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Parsed NTFS Volume Boot Record (BPB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtfsBootSector {
    /// Bytes per logical sector (`512`, `1024`, `2048`, or `4096`).
    pub bytes_per_sector: u16,
    /// Logical sectors per cluster (power of two, `1..=128`).
    pub sectors_per_cluster: u8,
    /// Total logical sectors in the volume.
    pub total_sectors: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFT`.
    pub mft_lcn: u64,
    /// Starting LCN of `$MFTMirr`.
    pub mft_mirror_lcn: u64,
    /// Decoded MFT record size in bytes.
    pub mft_record_size: u32,
    /// Volume serial number.
    pub serial_number: u64,
}

impl NtfsBootSector {
    /// Constructs a validated NTFS boot sector descriptor.
    pub fn new(
        bytes_per_sector: u16,
        sectors_per_cluster: u8,
        total_sectors: u64,
        mft_lcn: u64,
        mft_record_size: u32,
        serial_number: u64,
    ) -> Result<Self, NtfsError> {
        let valid_bps =
            bytes_per_sector.is_power_of_two() && (512..=4096).contains(&bytes_per_sector);
        let valid_spc = sectors_per_cluster.is_power_of_two() && sectors_per_cluster <= 128;
        let valid_rec =
            mft_record_size.is_power_of_two() && (512..=65536).contains(&mft_record_size);
        if !valid_bps
            || !valid_spc
            || !valid_rec
            || total_sectors == 0
            || total_sectors == NTFS_POISON_U64
            || mft_lcn == NTFS_POISON_U64
        {
            return Err(NtfsError::InvalidBootSector);
        }
        let total_clusters = total_sectors / u64::from(sectors_per_cluster);
        if mft_lcn >= total_clusters {
            return Err(NtfsError::InvalidBootSector);
        }
        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            total_sectors,
            mft_lcn,
            mft_mirror_lcn: mft_lcn,
            mft_record_size,
            serial_number,
        })
    }

    /// Cluster size in bytes (`bytes_per_sector * sectors_per_cluster`).
    #[must_use]
    pub const fn cluster_size(&self) -> u32 {
        (self.bytes_per_sector as u32) * (self.sectors_per_cluster as u32)
    }

    /// Total number of clusters in the volume.
    #[must_use]
    pub const fn total_clusters(&self) -> u64 {
        self.total_sectors / (self.sectors_per_cluster as u64)
    }

    /// Parses and validates an NTFS boot sector from a raw 512-byte buffer.
    pub fn parse(buf: &[u8]) -> Result<Self, NtfsError> {
        if buf.len() < NTFS_BOOT_SECTOR_SIZE {
            return Err(NtfsError::BufferTooShort);
        }
        if &buf[3..11] != NTFS_OEM_ID {
            return Err(NtfsError::InvalidBootSector);
        }
        if buf[510] != 0x55 || buf[511] != 0xAA {
            return Err(NtfsError::InvalidBootSector);
        }
        let bytes_per_sector = u16::from_le_bytes([buf[11], buf[12]]);
        let sectors_per_cluster = buf[13];
        let total_sectors = u64::from_le_bytes([
            buf[40], buf[41], buf[42], buf[43], buf[44], buf[45], buf[46], buf[47],
        ]);
        let mft_lcn = u64::from_le_bytes([
            buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
        ]);
        let mft_mirror_lcn = u64::from_le_bytes([
            buf[56], buf[57], buf[58], buf[59], buf[60], buf[61], buf[62], buf[63],
        ]);
        let raw_cpr = buf[64] as i8;
        let cluster_bytes = u32::from(bytes_per_sector)
            .checked_mul(u32::from(sectors_per_cluster))
            .ok_or(NtfsError::Overflow)?;
        let mft_record_size = if raw_cpr < 0 {
            let shift = (-i16::from(raw_cpr)) as u32;
            if shift > 16 {
                return Err(NtfsError::InvalidBootSector);
            }
            1u32 << shift
        } else if raw_cpr > 0 {
            (raw_cpr as u32)
                .checked_mul(cluster_bytes)
                .ok_or(NtfsError::Overflow)?
        } else {
            return Err(NtfsError::InvalidBootSector);
        };
        let serial_number = u64::from_le_bytes([
            buf[72], buf[73], buf[74], buf[75], buf[76], buf[77], buf[78], buf[79],
        ]);

        let mut parsed = Self::new(
            bytes_per_sector,
            sectors_per_cluster,
            total_sectors,
            mft_lcn,
            mft_record_size,
            serial_number,
        )?;
        if mft_mirror_lcn == NTFS_POISON_U64 || mft_mirror_lcn >= parsed.total_clusters() {
            return Err(NtfsError::InvalidBootSector);
        }
        parsed.mft_mirror_lcn = mft_mirror_lcn;
        Ok(parsed)
    }

    /// Encodes this boot sector into a 512-byte sector buffer.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), NtfsError> {
        if out.len() < NTFS_BOOT_SECTOR_SIZE {
            return Err(NtfsError::BufferTooShort);
        }
        if !self.mft_record_size.is_power_of_two()
            || !(512..=65536).contains(&self.mft_record_size)
            || !self.bytes_per_sector.is_power_of_two()
            || !(512..=4096).contains(&self.bytes_per_sector)
            || !self.sectors_per_cluster.is_power_of_two()
            || self.sectors_per_cluster > 128
        {
            return Err(NtfsError::InvalidBootSector);
        }
        out[..NTFS_BOOT_SECTOR_SIZE].fill(0);
        // Standard x86 jump instruction + NOP.
        out[0] = 0xEB;
        out[1] = 0x52;
        out[2] = 0x90;
        out[3..11].copy_from_slice(NTFS_OEM_ID);
        out[11..13].copy_from_slice(&self.bytes_per_sector.to_le_bytes());
        out[13] = self.sectors_per_cluster;
        out[21] = 0xF8; // fixed disk media descriptor
        out[40..48].copy_from_slice(&self.total_sectors.to_le_bytes());
        out[48..56].copy_from_slice(&self.mft_lcn.to_le_bytes());
        out[56..64].copy_from_slice(&self.mft_mirror_lcn.to_le_bytes());
        // Negative log2(mft_record_size) encoding (standard 1024 -> -10 = 0xF6).
        let shift = self.mft_record_size.trailing_zeros() as i8;
        out[64] = (-shift) as u8;
        out[68] = 0x01; // clusters per index buffer
        out[72..80].copy_from_slice(&self.serial_number.to_le_bytes());
        out[510] = 0x55;
        out[511] = 0xAA;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_rejects_poison_and_oob_mft_mirror_lcn() {
        let mut bpb = NtfsBootSector::new(512, 8, 1024, 2, 1024, 0xCAFE).unwrap();
        let mut raw = [0u8; NTFS_BOOT_SECTOR_SIZE];
        bpb.encode(&mut raw).unwrap();
        assert!(NtfsBootSector::parse(&raw).is_ok());

        // Poison mft_mirror_lcn must fail closed.
        raw[56..64].copy_from_slice(&NTFS_POISON_U64.to_le_bytes());
        assert_eq!(
            NtfsBootSector::parse(&raw),
            Err(NtfsError::InvalidBootSector)
        );

        // Out-of-bounds mft_mirror_lcn must fail closed.
        raw[56..64].copy_from_slice(&999u64.to_le_bytes());
        assert_eq!(
            NtfsBootSector::parse(&raw),
            Err(NtfsError::InvalidBootSector)
        );

        // Poison total_sectors rejected by constructor.
        assert_eq!(
            NtfsBootSector::new(512, 8, NTFS_POISON_U64, 2, 1024, 1),
            Err(NtfsError::InvalidBootSector)
        );

        // Zero mft_record_size rejected by encode().
        bpb.mft_record_size = 0;
        assert_eq!(bpb.encode(&mut raw), Err(NtfsError::InvalidBootSector));
    }
}
