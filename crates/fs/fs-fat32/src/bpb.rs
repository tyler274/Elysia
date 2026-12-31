use elysia_core::{
    CpuOps,
    error::{FsError, Result},
};
use log::warn;
use vfs::blk::buffer::BlockBuffer;

use super::{Cluster, Sector};

const MAX_FAT_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum cluster count on a FAT16 volume per the Microsoft FAT specification.
pub const MAX_FAT16_CLUSTERS: u32 = 65_524;

/// Discriminates supported read-only FAT volume layouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatKind {
    /// Legacy FAT16 with 16-bit FAT entries and a fixed root directory region.
    Fat16,
    /// FAT32 with 28-bit FAT entries and a cluster-chained root directory.
    Fat32,
}

#[derive(Debug)]
pub struct BiosParameterBlock {
    _jump: [u8; 3],
    _oem_id: [u8; 8],

    /* DOS 2.0 BPB */
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    // Number of sectors in the Reserved Region. Usually 32 (FAT32) or 1 (FAT16).
    pub reserved_sector_count: u16,
    pub num_fats: u8,
    pub root_entry_count: u16,
    _total_sectors_16: u16,
    _media_type: u8,
    _fat_size_16: u16,
    _sectors_per_track: u16,
    _head_count: u16,
    _hidden_sector_count: u32,
    _total_sectors_32: u32,

    /* Derived geometry */
    pub kind: FatKind,
    #[cfg_attr(not(kani), allow(dead_code))]
    pub total_sectors: u32,
    // The size of ONE FAT in sectors.
    pub fat_size_32: u32,
    pub root_dir_sectors: u32,
    _ext_flags: u16,
    _fs_version: u16,
    // The cluster number where the root directory starts (Cluster(0) on FAT16).
    pub root_cluster: Cluster,
    _fsinfo_sector: u16,
    // More stuff.  Ignored, for now.
}

impl BiosParameterBlock {
    pub async fn new<CPU: CpuOps>(dev: &BlockBuffer<CPU>) -> Result<Self> {
        let mut raw = [0u8; 50];
        dev.read_at(0, &mut raw).await?;
        Self::from_bytes(&raw)
    }

    /// Parses and validates a 50-byte FAT16 or FAT32 BPB header.
    pub fn from_bytes(raw: &[u8; 50]) -> Result<Self> {
        let bytes_per_sector = u16::from_le_bytes([raw[11], raw[12]]);
        let sectors_per_cluster = raw[13];
        let reserved_sector_count = u16::from_le_bytes([raw[14], raw[15]]);
        let num_fats = raw[16];
        let root_entry_count = u16::from_le_bytes([raw[17], raw[18]]);
        let total_sectors_16 = u16::from_le_bytes([raw[19], raw[20]]);
        let fat_size_16 = u16::from_le_bytes([raw[22], raw[23]]);
        let total_sectors_32 = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);

        match bytes_per_sector {
            512 | 1024 | 2048 | 4096 => {}
            _ => {
                warn!(
                    "Bytes per sector {bytes_per_sector} is not a valid value (must be 512, 1024, 2048, or 4096)."
                );
                return Err(FsError::InvalidFs.into());
            }
        }
        if !bytes_per_sector.is_power_of_two() {
            return Err(FsError::InvalidFs.into());
        }
        if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
            warn!("Sectors per cluster 0x{sectors_per_cluster:X} not a power of two.");
            return Err(FsError::InvalidFs.into());
        }
        if reserved_sector_count == 0 {
            warn!("FAT reserved_sector_count is zero");
            return Err(FsError::InvalidFs.into());
        }
        if num_fats == 0 {
            warn!("Volume has 0 FATs, which is invalid.");
            return Err(FsError::InvalidFs.into());
        }

        let (kind, total_sectors, fat_size, root_dir_sectors, root_cluster) =
            if fat_size_16 == 0 && root_entry_count == 0 && total_sectors_16 == 0 {
                let fat_size_32 = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
                let root_cluster =
                    Cluster(u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]));
                if total_sectors_32 == 0 {
                    warn!("FAT32 total_sectors_32 is zero");
                    return Err(FsError::InvalidFs.into());
                }
                if fat_size_32 == 0 {
                    warn!("FAT32 size is zero");
                    return Err(FsError::InvalidFs.into());
                }
                if !root_cluster.is_valid() {
                    warn!("Root cluster {root_cluster} < 2.");
                    return Err(FsError::InvalidFs.into());
                }
                (
                    FatKind::Fat32,
                    total_sectors_32,
                    fat_size_32,
                    0u32,
                    root_cluster,
                )
            } else if fat_size_16 != 0 && root_entry_count != 0 {
                let total_sectors = if total_sectors_16 != 0 {
                    total_sectors_16 as u32
                } else {
                    total_sectors_32
                };
                if total_sectors == 0 {
                    warn!("FAT16 total_sectors is zero");
                    return Err(FsError::InvalidFs.into());
                }
                let root_bytes = (root_entry_count as u32)
                    .checked_mul(32)
                    .ok_or(FsError::InvalidFs)?;
                let root_dir_sectors = root_bytes.div_ceil(bytes_per_sector as u32);
                (
                    FatKind::Fat16,
                    total_sectors,
                    fat_size_16 as u32,
                    root_dir_sectors,
                    Cluster(0),
                )
            } else {
                warn!("Unsupported or inconsistent FAT BPB geometry");
                return Err(FsError::InvalidFs.into());
            };

        let fat_bytes = (fat_size as u64)
            .checked_mul(bytes_per_sector as u64)
            .ok_or(FsError::InvalidFs)?;
        if fat_bytes > MAX_FAT_BYTES {
            warn!("FAT table size ({fat_bytes} bytes) exceeds limit");
            return Err(FsError::InvalidFs.into());
        }

        let total_fat_sectors = (fat_size as u64)
            .checked_mul(num_fats as u64)
            .ok_or(FsError::InvalidFs)?;
        let data_start = (reserved_sector_count as u64)
            .checked_add(total_fat_sectors)
            .and_then(|v| v.checked_add(root_dir_sectors as u64))
            .ok_or(FsError::InvalidFs)?;
        if data_start >= total_sectors as u64 {
            warn!("FAT data region starts past end of volume");
            return Err(FsError::InvalidFs.into());
        }

        let total_data_sectors = total_sectors - data_start as u32;
        let max_clusters = total_data_sectors / sectors_per_cluster as u32;
        if kind == FatKind::Fat32 {
            if root_cluster.0 - 2 >= max_clusters {
                warn!(
                    "FAT32 root_cluster {root_cluster} exceeds volume cluster count {max_clusters}"
                );
                return Err(FsError::InvalidFs.into());
            }
        } else if max_clusters == 0 || max_clusters > MAX_FAT16_CLUSTERS {
            warn!("FAT16 cluster count {max_clusters} out of bounds");
            return Err(FsError::InvalidFs.into());
        }

        Ok(Self {
            _jump: [raw[0], raw[1], raw[2]],
            _oem_id: raw[3..11].try_into().expect("8-byte OEM ID slice"),
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sector_count,
            num_fats,
            root_entry_count,
            _total_sectors_16: total_sectors_16,
            _media_type: raw[21],
            _fat_size_16: fat_size_16,
            _sectors_per_track: u16::from_le_bytes([raw[24], raw[25]]),
            _head_count: u16::from_le_bytes([raw[26], raw[27]]),
            _hidden_sector_count: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            _total_sectors_32: total_sectors_32,
            kind,
            total_sectors,
            fat_size_32: fat_size,
            root_dir_sectors,
            _ext_flags: u16::from_le_bytes([raw[40], raw[41]]),
            _fs_version: u16::from_le_bytes([raw[42], raw[43]]),
            root_cluster,
            _fsinfo_sector: u16::from_le_bytes([raw[48], raw[49]]),
        })
    }

    pub fn sector_offset(&self, sector: Sector) -> u64 {
        sector.0 as u64 * self.bytes_per_sector as u64
    }

    pub fn fat_region(&self, fat_number: usize) -> Option<(Sector, Sector)> {
        if fat_number >= self.num_fats as usize {
            None
        } else {
            let fat_idx = u32::try_from(fat_number).ok()?;
            let offset = self.fat_size_32.checked_mul(fat_idx)?;
            let start = self.fat_region_start().0.checked_add(offset)?;
            let end = start.checked_add(self.fat_size_32)?;

            Some((Sector(start), Sector(end)))
        }
    }

    /// Returns `(start_sector, end_sector, byte_len)` for a FAT16 fixed root directory.
    pub fn root_dir_region(&self) -> Option<(Sector, Sector, u64)> {
        if self.kind != FatKind::Fat16 {
            return None;
        }
        let fat_total = self.fat_size_32.checked_mul(self.num_fats as u32)?;
        let start = (self.reserved_sector_count as u32).checked_add(fat_total)?;
        let end = start.checked_add(self.root_dir_sectors)?;
        let byte_len = (self.root_entry_count as u64).checked_mul(32)?;
        Some((Sector(start), Sector(end), byte_len))
    }

    pub fn fat_region_start(&self) -> Sector {
        Sector(self.reserved_sector_count as _)
    }

    pub fn fat_len(&self) -> Sector {
        Sector(self.fat_size_32 as _)
    }

    pub fn data_region_start(&self) -> Sector {
        Sector(
            self.fat_region_start().0
                + self.fat_len().0 * self.num_fats as u32
                + self.root_dir_sectors,
        )
    }

    pub fn sector_size(&self) -> usize {
        self.bytes_per_sector as _
    }

    /// Returns the validated FAT32 `FSInfo` sector, if configured.
    pub fn fsinfo_sector(&self) -> Option<Sector> {
        if self.kind != FatKind::Fat32 {
            return None;
        }
        let sec = self._fsinfo_sector;
        if sec == 0 || sec >= self.reserved_sector_count {
            return None;
        }
        Some(Sector(sec as u32))
    }

    /// Returns the exclusive upper bound on valid cluster indices (`2..max`).
    pub fn max_cluster_index(&self) -> u32 {
        let data_start = self.data_region_start().0;
        let data_sectors = self.total_sectors.saturating_sub(data_start);
        let data_clusters = data_sectors / (self.sectors_per_cluster as u32).max(1);
        data_clusters.saturating_add(2)
    }

    pub fn cluster_to_sectors(&self, cluster: Cluster) -> Result<impl Iterator<Item = Sector>> {
        let rel = cluster.0.checked_sub(2).ok_or_else(|| {
            warn!("Cannot convert sentinel cluster number");
            FsError::InvalidFs
        })?;
        let spc = self.sectors_per_cluster as u32;
        let rel_sectors = rel.checked_mul(spc).ok_or(FsError::InvalidFs)?;
        let root_sector = self
            .data_region_start()
            .0
            .checked_add(rel_sectors)
            .ok_or(FsError::InvalidFs)?;
        let end_sector = root_sector.checked_add(spc).ok_or(FsError::InvalidFs)?;

        Ok(Sector(root_sector).sectors_until(Sector(end_sector)))
    }
}

#[cfg(test)]
pub mod test {
    use super::{BiosParameterBlock, Cluster, Sector};

    // A helper to create a typical FAT32 BPB for testing.
    pub fn create_test_bpb() -> BiosParameterBlock {
        BiosParameterBlock {
            _jump: [0; 3],
            _oem_id: [0; 8],
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            reserved_sector_count: 32,
            num_fats: 2,
            root_entry_count: 0,
            _total_sectors_16: 0,
            _media_type: 0,
            _fat_size_16: 0,
            _sectors_per_track: 0,
            _head_count: 0,
            _hidden_sector_count: 0,
            _total_sectors_32: 0,
            kind: super::FatKind::Fat32,
            total_sectors: 0,
            fat_size_32: 1000, // Size of ONE FAT in sectors
            root_dir_sectors: 0,
            _ext_flags: 0,
            _fs_version: 0,
            root_cluster: Cluster(2),
            _fsinfo_sector: 0,
        }
    }

    #[test]
    fn sector_iter() {
        let sec = Sector(3);
        let mut iter = sec.sectors_until(Sector(6));

        assert_eq!(iter.next(), Some(Sector(3)));
        assert_eq!(iter.next(), Some(Sector(4)));
        assert_eq!(iter.next(), Some(Sector(5)));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn cluster_validity() {
        assert!(!Cluster(0).is_valid());
        assert!(!Cluster(1).is_valid());
        assert!(Cluster(2).is_valid());
        assert!(Cluster(u32::MAX).is_valid());
    }

    #[test]
    fn fat_layout_calculations() {
        let bpb = create_test_bpb();

        // The first FAT should start immediately after the reserved region.
        assert_eq!(bpb.fat_region_start(), Sector(32));

        assert_eq!(bpb.fat_len(), Sector(1000));

        // 32 (reserved) + 2 * 1000 (fats) = 2032
        assert_eq!(bpb.data_region_start(), Sector(2032));
    }

    #[test]
    fn fat_region_lookup() {
        let bpb = create_test_bpb();

        // First FAT (FAT 0)
        let (start0, end0) = bpb.fat_region(0).unwrap();
        assert_eq!(start0, Sector(32));
        assert_eq!(end0, Sector(32 + 1000));

        // Second FAT (FAT 1)
        let (start1, end1) = bpb.fat_region(1).unwrap();
        assert_eq!(start1, Sector(32 + 1000));
        assert_eq!(end1, Sector(32 + 1000 + 1000));

        // There is no third FAT
        assert!(bpb.fat_region(2).is_none());
    }

    #[test]
    fn cluster_to_sector_conversion() {
        let bpb = create_test_bpb();
        let data_start = bpb.data_region_start(); // 2032
        let spc = bpb.sectors_per_cluster as u32; // 8

        // Cluster 2 is the first data cluster. It should start at the beginning
        // of the data region.
        let mut cluster2_sectors = bpb.cluster_to_sectors(Cluster(2)).unwrap();
        assert_eq!(cluster2_sectors.next(), Some(Sector(data_start.0))); // 2032
        assert_eq!(
            cluster2_sectors.last(),
            Some(Sector(data_start.0 + spc - 1))
        ); // 2039

        // Cluster 3 is the second data cluster.
        let mut cluster3_sectors = bpb.cluster_to_sectors(Cluster(3)).unwrap();
        assert_eq!(cluster3_sectors.next(), Some(Sector(data_start.0 + spc))); // 2040
        assert_eq!(
            cluster3_sectors.last(),
            Some(Sector(data_start.0 + 2 * spc - 1))
        ); // 2047
    }

    #[test]
    fn cluster_to_sector_invalid_input() {
        let bpb = create_test_bpb();

        // Clusters 0 and 1 are reserved and should not be converted to sectors.
        assert!(bpb.cluster_to_sectors(Cluster(0)).is_err());
        assert!(bpb.cluster_to_sectors(Cluster(1)).is_err());
        // Overflowing cluster numbers must return Err rather than panicking.
        assert!(bpb.cluster_to_sectors(Cluster(u32::MAX)).is_err());
    }

    #[test]
    fn fat_region_overflow_returns_none() {
        let mut bpb = create_test_bpb();
        bpb.fat_size_32 = u32::MAX;
        assert!(bpb.fat_region(0).is_none());
        assert!(bpb.fat_region(1).is_none());
    }

    #[test]
    fn parses_qemu_vvfat_fat16_bpb() {
        let mut raw = [0u8; 50];
        raw[11..13].copy_from_slice(&512u16.to_le_bytes());
        raw[13] = 16;
        raw[14..16].copy_from_slice(&1u16.to_le_bytes());
        raw[16] = 2;
        raw[17..19].copy_from_slice(&512u16.to_le_bytes());
        raw[19..21].copy_from_slice(&0u16.to_le_bytes());
        raw[22..24].copy_from_slice(&252u16.to_le_bytes());
        raw[32..36].copy_from_slice(&1_032_129u32.to_le_bytes());
        // QEMU vvfat puts non-zero garbage in fat_size_32 for FAT16 volumes.
        raw[36..40].copy_from_slice(&4_247_322_752u32.to_le_bytes());

        let bpb = BiosParameterBlock::from_bytes(&raw).unwrap();
        assert_eq!(bpb.kind, super::FatKind::Fat16);
        assert_eq!(bpb.fat_size_32, 252);
        assert_eq!(bpb.root_dir_sectors, 32);
        assert_eq!(bpb.root_cluster, Cluster(0));
        assert_eq!(
            bpb.root_dir_region(),
            Some((Sector(505), Sector(537), 16_384))
        );
        assert_eq!(bpb.data_region_start(), Sector(537));
        assert_eq!(
            bpb.cluster_to_sectors(Cluster(2)).unwrap().next(),
            Some(Sector(537))
        );
    }

    #[test]
    fn rejects_inconsistent_fat16_bpb() {
        let mut raw = [0u8; 50];
        raw[11..13].copy_from_slice(&512u16.to_le_bytes());
        raw[13] = 16;
        raw[14..16].copy_from_slice(&1u16.to_le_bytes());
        raw[16] = 2;
        raw[17..19].copy_from_slice(&0u16.to_le_bytes());
        raw[22..24].copy_from_slice(&252u16.to_le_bytes());
        raw[32..36].copy_from_slice(&1_032_129u32.to_le_bytes());
        assert!(BiosParameterBlock::from_bytes(&raw).is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fat16_bpb_data_start_within_volume() {
        let mut raw = [0u8; 50];
        let spc: u8 = kani::any();
        let reserved: u16 = kani::any();
        let num_fats: u8 = kani::any();
        let root_entries: u16 = kani::any();
        let fat16: u16 = kani::any();
        let tot32: u32 = kani::any();

        raw[11..13].copy_from_slice(&512u16.to_le_bytes());
        raw[13] = spc;
        raw[14..16].copy_from_slice(&reserved.to_le_bytes());
        raw[16] = num_fats;
        raw[17..19].copy_from_slice(&root_entries.to_le_bytes());
        raw[22..24].copy_from_slice(&fat16.to_le_bytes());
        raw[32..36].copy_from_slice(&tot32.to_le_bytes());

        if let Ok(bpb) = BiosParameterBlock::from_bytes(&raw) {
            assert!(bpb.reserved_sector_count >= 1);
            assert!(bpb.num_fats >= 1);
            assert!(bpb.sectors_per_cluster.is_power_of_two());
            assert!(bpb.data_region_start().0 < bpb.total_sectors);
            if bpb.kind == FatKind::Fat16 {
                let (start, end, bytes) = bpb.root_dir_region().unwrap();
                assert!(start.0 < end.0);
                assert!(end.0 == bpb.data_region_start().0);
                assert!(bytes == (bpb.root_entry_count as u64) * 32);
            }
        }
    }
}
