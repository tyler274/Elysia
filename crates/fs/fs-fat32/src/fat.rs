use elysia_core::{
    CpuOps,
    error::{FsError, IoError, Result},
};
use vfs::blk::buffer::BlockBuffer;

use alloc::vec;
use alloc::vec::Vec;

use super::{
    Cluster,
    bpb::{BiosParameterBlock, FatKind},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FatEntry {
    Eoc,
    NextCluster(Cluster),
    Bad,
    Reserved,
    Free,
}

impl FatEntry {
    /// Encodes a FAT16 table entry.
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Free => 0x0000,
            Self::Reserved => 0x0001,
            Self::NextCluster(c) => c.0 as u16,
            Self::Bad => 0xFFF7,
            Self::Eoc => 0xFFFF,
        }
    }

    /// Encodes a FAT32 table entry while preserving the upper 4 reserved bits of `prev_raw`.
    pub const fn to_u32(self, prev_raw: u32) -> u32 {
        let high = prev_raw & 0xF000_0000;
        let low = match self {
            Self::Free => 0x0000_0000,
            Self::Reserved => 0x0000_0001,
            Self::NextCluster(c) => c.0 & 0x0FFF_FFFF,
            Self::Bad => 0x0FFF_FFF7,
            Self::Eoc => 0x0FFF_FFFF,
        };
        high | low
    }
}

/// FAT32 FSInfo lead, struct, and trail signatures.
const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
const FSINFO_STRUC_SIG: u32 = 0x6141_7272;
const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;

impl From<u16> for FatEntry {
    fn from(value: u16) -> Self {
        match value {
            0x0000 => Self::Free,
            0x0001 => Self::Reserved,
            n @ 0x0002..=0xFFF6 => Self::NextCluster(Cluster(n as u32)),
            0xFFF7 => Self::Bad,
            0xFFF8..=0xFFFF => Self::Eoc,
        }
    }
}

impl From<u32> for FatEntry {
    fn from(value: u32) -> Self {
        match value & 0x0fffffff {
            0 => Self::Free,
            1 => Self::Reserved,
            n @ 2..=0xFFFFFF6 => Self::NextCluster(Cluster(n)),
            0xFFFFFF7 => Self::Bad,
            0xFFFFFF8..=0xFFFFFFF => Self::Eoc,
            _ => unreachable!("The last nibble has been masked"),
        }
    }
}

#[derive(PartialEq, Eq, Debug)]
pub struct Fat {
    data: Vec<FatEntry>,
}

pub struct ClusterChainIterator<'a> {
    fat: &'a Fat,
    current_or_next: Option<Cluster>,
    // Floyd's hare cursor + pigeonhole step cap prevent infinite loops on
    // cyclic FAT chains (CWE-835).
    hare: Option<Cluster>,
    steps_left: usize,
    started: bool,
}

impl<'a> ClusterChainIterator<'a> {
    fn step_next(&self, cluster: Cluster) -> Option<Cluster> {
        match self.fat.data.get(cluster.value()) {
            Some(FatEntry::NextCluster(next)) => Some(*next),
            _ => None,
        }
    }
}

impl<'a> Iterator for ClusterChainIterator<'a> {
    type Item = Result<Cluster>;

    fn next(&mut self) -> Option<Self::Item> {
        let cluster_to_return = self.current_or_next?;

        if self.steps_left == 0 {
            self.current_or_next = None;
            self.hare = None;
            return Some(Err(IoError::MetadataCorruption.into()));
        }
        self.steps_left -= 1;

        if self.started {
            if let Some(h) = self.hare {
                let h1 = self.step_next(h);
                self.hare = h1.and_then(|c| self.step_next(c));
                if self.hare == Some(cluster_to_return) {
                    self.current_or_next = None;
                    self.hare = None;
                    return Some(Err(IoError::MetadataCorruption.into()));
                }
            }
        } else {
            self.started = true;
            // Advance hare by 1 initially so the first check compares distinct steps.
            self.hare = self.step_next(cluster_to_return);
        }

        let entry = match self.fat.data.get(cluster_to_return.value()) {
            Some(entry) => entry,
            None => {
                self.current_or_next = None;
                self.hare = None;
                return Some(Err(IoError::OutOfBounds.into()));
            }
        };

        match entry {
            FatEntry::Eoc => {
                self.current_or_next = None;
                self.hare = None;
            }
            FatEntry::NextCluster(next) => {
                self.current_or_next = Some(*next);
            }
            FatEntry::Bad | FatEntry::Reserved | FatEntry::Free => {
                self.current_or_next = None;
                self.hare = None;
                return Some(Err(IoError::MetadataCorruption.into()));
            }
        }

        Some(Ok(cluster_to_return))
    }
}

impl Fat {
    pub async fn read_fat<CPU: CpuOps>(
        dev: &BlockBuffer<CPU>,
        bpb: &BiosParameterBlock,
        fat_number: usize,
    ) -> Result<Self> {
        let (start, end) = bpb.fat_region(fat_number).ok_or(FsError::InvalidFs)?;
        let sector_count = end.0.checked_sub(start.0).ok_or(FsError::InvalidFs)? as usize;
        let fat_bytes = (sector_count as u64)
            .checked_mul(bpb.sector_size() as u64)
            .ok_or(FsError::InvalidFs)?;
        if fat_bytes > 32 * 1024 * 1024 {
            return Err(FsError::InvalidFs.into());
        }

        let entry_bytes = match bpb.kind {
            FatKind::Fat16 => 2usize,
            FatKind::Fat32 => 4usize,
        };
        let entries_per_sector = bpb.sector_size() / entry_bytes;
        // Cap initial capacity so untrusted metadata cannot trigger a huge
        // upfront allocation.
        let mut fat: Vec<FatEntry> =
            Vec::with_capacity(sector_count.min(256).saturating_mul(entries_per_sector));

        let mut buf = vec![0; bpb.sector_size()];

        for sec in start.sectors_until(end) {
            dev.read_at(bpb.sector_offset(sec), &mut buf).await?;

            match bpb.kind {
                FatKind::Fat16 => {
                    fat.extend(
                        buf.as_chunks::<2>()
                            .0
                            .iter()
                            .map(|chunk| u16::from_le_bytes(*chunk))
                            .map(FatEntry::from),
                    );
                }
                FatKind::Fat32 => {
                    fat.extend(
                        buf.as_chunks::<4>()
                            .0
                            .iter()
                            .map(|chunk| u32::from_le_bytes(*chunk))
                            .map(FatEntry::from),
                    );
                }
            }
        }

        Ok(Self { data: fat })
    }

    pub fn get_cluster_chain(&self, root: Cluster) -> impl Iterator<Item = Result<Cluster>> {
        ClusterChainIterator {
            fat: self,
            current_or_next: Some(root),
            hare: Some(root),
            steps_left: self.data.len(),
            started: false,
        }
    }

    pub fn set_entry(&mut self, cluster: Cluster, entry: FatEntry) -> Result<()> {
        if !cluster.is_valid() {
            return Err(FsError::InvalidFs.into());
        }
        let slot = self
            .data
            .get_mut(cluster.value())
            .ok_or(IoError::OutOfBounds)?;
        *slot = entry;
        Ok(())
    }

    pub fn alloc_cluster(&mut self, max_cluster: u32, hint: u32) -> Result<Cluster> {
        let limit = (max_cluster as usize).min(self.data.len());
        if limit <= 2 {
            return Err(elysia_core::error::KernelError::NoSpace);
        }
        let span = limit - 2;
        let start = if hint >= 2 && (hint as usize) < limit {
            hint as usize
        } else {
            2
        };
        for step in 0..span {
            let idx = 2 + ((start - 2 + step) % span);
            if self.data[idx] == FatEntry::Free {
                self.data[idx] = FatEntry::Eoc;
                return Ok(Cluster(idx as u32));
            }
        }
        Err(elysia_core::error::KernelError::NoSpace)
    }

    /// Allocates and links `count` free clusters starting from `hint`.
    /// On `NoSpace`, rolls back all partial allocations made by this call.
    pub fn alloc_clusters(
        &mut self,
        count: usize,
        max_cluster: u32,
        hint: u32,
    ) -> Result<Vec<Cluster>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let limit = (max_cluster as usize).min(self.data.len());
        if limit <= 2 {
            return Err(elysia_core::error::KernelError::NoSpace);
        }
        let span = limit - 2;
        let mut cursor = if hint >= 2 && (hint as usize) < limit {
            hint as usize - 2
        } else {
            0
        };
        let mut allocated: Vec<Cluster> = Vec::with_capacity(count);
        let mut scanned = 0usize;
        while allocated.len() < count && scanned < span {
            let idx = 2 + cursor;
            cursor = (cursor + 1) % span;
            scanned += 1;
            if self.data[idx] == FatEntry::Free {
                let next = Cluster(idx as u32);
                self.data[idx] = FatEntry::Eoc;
                if let Some(&prev) = allocated.last() {
                    self.data[prev.value()] = FatEntry::NextCluster(next);
                }
                allocated.push(next);
            }
        }
        if allocated.len() < count {
            for c in allocated {
                self.data[c.value()] = FatEntry::Free;
            }
            return Err(elysia_core::error::KernelError::NoSpace);
        }
        Ok(allocated)
    }

    pub fn free_chain(&mut self, start: Cluster) -> Result<u32> {
        if start.0 == 0 {
            return Ok(0);
        }
        let mut chain = Vec::new();
        for res in self.get_cluster_chain(start) {
            chain.push(res?);
        }
        let freed = chain.len() as u32;
        for c in chain {
            if c.is_valid() && c.value() < self.data.len() {
                self.data[c.value()] = FatEntry::Free;
            }
        }
        Ok(freed)
    }

    pub fn count_free(&self, max_cluster: u32) -> u32 {
        let limit = (max_cluster as usize).min(self.data.len());
        if limit <= 2 {
            return 0;
        }
        self.data[2..limit]
            .iter()
            .filter(|&&e| e == FatEntry::Free)
            .count() as u32
    }

    pub async fn flush_all<CPU: CpuOps>(
        &self,
        dev: &BlockBuffer<CPU>,
        bpb: &BiosParameterBlock,
    ) -> Result<()> {
        let sec_sz = bpb.sector_size();
        let mut sector_buf = vec![0u8; sec_sz];
        for fat_num in 0..bpb.num_fats as usize {
            let (start, end) = bpb.fat_region(fat_num).ok_or(FsError::InvalidFs)?;
            let mut idx = 0usize;
            for sec in start.sectors_until(end) {
                let off = bpb.sector_offset(sec);
                dev.read_at(off, &mut sector_buf).await?;
                match bpb.kind {
                    FatKind::Fat16 => {
                        for chunk in sector_buf.as_chunks_mut::<2>().0 {
                            if idx >= self.data.len() {
                                break;
                            }
                            // Entries 0 and 1 hold media descriptor and dirty flags; preserve them verbatim.
                            if idx >= 2 {
                                let encoded = self.data[idx].to_u16().to_le_bytes();
                                chunk.copy_from_slice(&encoded);
                            }
                            idx += 1;
                        }
                    }
                    FatKind::Fat32 => {
                        for chunk in sector_buf.as_chunks_mut::<4>().0 {
                            if idx >= self.data.len() {
                                break;
                            }
                            // Entries 0 and 1 hold media descriptor and dirty flags; preserve them verbatim.
                            if idx >= 2 {
                                let prev = u32::from_le_bytes(*chunk);
                                let encoded = self.data[idx].to_u32(prev).to_le_bytes();
                                chunk.copy_from_slice(&encoded);
                            }
                            idx += 1;
                        }
                    }
                }
                dev.write_at(off, &sector_buf).await?;
            }
        }
        Ok(())
    }

    pub async fn update_fsinfo<CPU: CpuOps>(
        dev: &BlockBuffer<CPU>,
        bpb: &BiosParameterBlock,
        free_count: u32,
        next_free: u32,
    ) -> Result<()> {
        let Some(fsinfo_sec) = bpb.fsinfo_sector() else {
            return Ok(());
        };
        if bpb.sector_size() < 512 {
            return Ok(());
        }
        let off = bpb.sector_offset(fsinfo_sec);
        let mut buf = vec![0u8; bpb.sector_size()];
        dev.read_at(off, &mut buf).await?;
        let lead = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let struc = u32::from_le_bytes([buf[484], buf[485], buf[486], buf[487]]);
        let trail = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if lead != FSINFO_LEAD_SIG || struc != FSINFO_STRUC_SIG || trail != FSINFO_TRAIL_SIG {
            return Err(FsError::InvalidFs.into());
        }
        buf[488..492].copy_from_slice(&free_count.to_le_bytes());
        buf[492..496].copy_from_slice(&next_free.to_le_bytes());
        dev.write_at(off, &buf).await
    }
}

#[cfg(test)]
mod test {
    use crate::Cluster;
    use crate::bpb::test::create_test_bpb;
    use crate::fat::{Fat, FatEntry};
    use async_trait::async_trait;
    use elysia_core::error::{IoError, KernelError, Result};
    use vfs::{BlockDevice, blk::buffer::BlockBuffer};

    const EOC: u32 = 0xFFFFFFFF;
    const BAD: u32 = 0xFFFFFFF7;
    const FREE: u32 = 0;
    const RESERVED: u32 = 1;

    struct MemBlkDevice {
        data: Vec<u8>,
    }

    #[async_trait]
    impl BlockDevice for MemBlkDevice {
        /// Read one or more blocks starting at `block_id`.
        /// The `buf` length must be a multiple of `block_size`.
        async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
            buf.copy_from_slice(&self.data[block_id as usize..block_id as usize + buf.len()]);
            Ok(())
        }

        /// Write one or more blocks starting at `block_id`.
        /// The `buf` length must be a multiple of `block_size`.
        async fn write(&self, _block_id: u64, _buf: &[u8]) -> Result<()> {
            unimplemented!()
        }

        /// The size of a single block in bytes.
        fn block_size(&self) -> usize {
            1
        }

        /// Flushes any caches to the underlying device.
        async fn sync(&self) -> Result<()> {
            unimplemented!()
        }
    }

    fn setup_fat_test(fat_data: &[u32]) -> BlockBuffer<elysia_core::test::MockCpuOps> {
        let mut data = Vec::new();
        data.extend(fat_data.iter().flat_map(|x| x.to_le_bytes()));

        BlockBuffer::new(Box::new(MemBlkDevice { data }))
    }

    #[tokio::test]
    async fn test_read_fat_simple_parse() {
        let fat_data = [
            FREE,                    // Cluster 0
            RESERVED,                // Cluster 1
            EOC,                     // Cluster 2
            5,                       // Cluster 3 -> 5
            BAD,                     // Cluster 4
            EOC,                     // Cluster 5
            0xDEADBEEF & 0x0FFFFFFF, // Test masking of top bits
        ];

        let device = setup_fat_test(&fat_data);
        let mut bpb = create_test_bpb();
        bpb.bytes_per_sector = fat_data.len() as u16 * 4;
        bpb.sectors_per_cluster = 1;
        bpb.num_fats = 1;
        bpb.fat_size_32 = 1;
        bpb.reserved_sector_count = 0;

        let fat = Fat::read_fat(&device, &bpb, 0)
            .await
            .expect("read_fat should succeed");

        assert_eq!(
            fat.data.len(),
            fat_data.len(),
            "Parsed FAT has incorrect length"
        );
        assert_eq!(fat.data[0], FatEntry::Free);
        assert_eq!(fat.data[1], FatEntry::Reserved);
        assert_eq!(fat.data[2], FatEntry::Eoc);
        assert_eq!(fat.data[3], FatEntry::NextCluster(Cluster(5)));
        assert_eq!(fat.data[4], FatEntry::Bad);
        assert_eq!(fat.data[5], FatEntry::Eoc);
        // Ensure the top 4 bits are ignored.
        assert_eq!(fat.data[6], FatEntry::NextCluster(Cluster(0x0EADBEEF)));
    }

    #[tokio::test]
    async fn test_read_fat_across_multiple_sectors() {
        // A sector size of 512 bytes can hold 128 u32 entries.
        // We'll create a FAT that is slightly larger to force a multi-sector read.
        let mut fat_data = Vec::with_capacity(150);
        for i in 0..150 {
            fat_data.push(i + 2); // Create a simple chain: 0->2, 1->3, etc.
        }
        fat_data[149] = 0xFFFFFFFF; // End the last chain

        let device = setup_fat_test(&fat_data);
        let mut bpb = create_test_bpb();
        bpb.bytes_per_sector = 300;
        bpb.num_fats = 1;
        bpb.reserved_sector_count = 0;
        bpb.sectors_per_cluster = 1;
        bpb.fat_size_32 = 2;

        let fat = super::Fat::read_fat(&device, &bpb, 0)
            .await
            .expect("read_fat should succeed");

        assert!(super::Fat::read_fat(&device, &bpb, 1).await.is_err());

        assert_eq!(fat.data.len(), 150, "Parsed FAT has incorrect length");
        assert_eq!(fat.data[0], FatEntry::NextCluster(Cluster(2)));
        assert_eq!(fat.data[127], FatEntry::NextCluster(Cluster(129))); // End of 1st sector
        assert_eq!(fat.data[128], FatEntry::NextCluster(Cluster(130))); // Start of 2nd sector
        assert_eq!(fat.data[149], FatEntry::Eoc);
    }

    fn setup_chain_test_fat() -> super::Fat {
        #[rustfmt::skip]
        let fat_data = [
            /* 0  */ FREE,
            /* 1  */ RESERVED,
            /* 2  */ EOC, // Single-cluster file
            /* 3  */ 4, // Start of linear chain
            /* 4  */ 5,
            /* 5  */ EOC,
            /* 6  */ 10, // Start of fragmented chain
            /* 7  */ 9, // Chain leading to a bad cluster
            /* 8  */ EOC,
            /* 9  */ BAD,
            /* 10 */ 8,
            /* 11 */ 12, // Chain leading to a free cluster
            /* 12 */ FREE,
            /* 13 */ 14, // Chain with a cycle
            /* 14 */ 15,
            /* 15 */ 13,
            /* 16 */ 99, // Chain pointing out of bounds
        ];

        let data = fat_data.iter().map(|&v| FatEntry::from(v)).collect();
        Fat { data }
    }

    #[test]
    fn test_chain_single_cluster() {
        let fat = setup_chain_test_fat();
        let chain: Vec<_> = fat.get_cluster_chain(Cluster(2)).collect();
        assert_eq!(chain, vec![Ok(Cluster(2))]);
    }

    #[test]
    fn test_chain_linear() {
        let fat = setup_chain_test_fat();
        let chain: Vec<_> = fat.get_cluster_chain(Cluster(3)).collect();
        assert_eq!(chain, vec![Ok(Cluster(3)), Ok(Cluster(4)), Ok(Cluster(5))]);
    }

    #[tokio::test]
    async fn test_read_fat16_simple_parse() {
        let entries: [u16; 6] = [0x0000, 0x0001, 0xFFF8, 4, 0xFFF7, 0xFFFF];
        let mut data = Vec::new();
        for e in entries {
            data.extend(e.to_le_bytes());
        }
        let device =
            BlockBuffer::<elysia_core::test::MockCpuOps>::new(Box::new(MemBlkDevice { data }));
        let mut bpb = create_test_bpb();
        bpb.kind = crate::bpb::FatKind::Fat16;
        bpb.bytes_per_sector = 12;
        bpb.sectors_per_cluster = 1;
        bpb.num_fats = 1;
        bpb.fat_size_32 = 1;
        bpb.reserved_sector_count = 0;

        let fat = Fat::read_fat(&device, &bpb, 0).await.unwrap();
        assert_eq!(fat.data.len(), entries.len());
        assert_eq!(fat.data[0], FatEntry::Free);
        assert_eq!(fat.data[1], FatEntry::Reserved);
        assert_eq!(fat.data[2], FatEntry::Eoc);
        assert_eq!(fat.data[3], FatEntry::NextCluster(Cluster(4)));
        assert_eq!(fat.data[4], FatEntry::Bad);
        assert_eq!(fat.data[5], FatEntry::Eoc);
    }

    #[test]
    fn test_chain_fragmented() {
        let fat = setup_chain_test_fat();
        let chain: Vec<_> = fat.get_cluster_chain(Cluster(6)).collect();
        assert_eq!(chain, vec![Ok(Cluster(6)), Ok(Cluster(10)), Ok(Cluster(8))]);
    }

    #[test]
    fn test_chain_points_to_bad_cluster() {
        let fat = setup_chain_test_fat();
        let chain: Vec<_> = fat.get_cluster_chain(Cluster(7)).collect();
        assert_eq!(chain.len(), 2);
        assert!(
            chain[1].is_err(),
            "Should fail when chain encounters a bad cluster"
        );
        assert!(matches!(
            chain[1],
            Err(KernelError::Io(IoError::MetadataCorruption))
        ));
    }

    #[test]
    fn test_chain_points_to_free_cluster() {
        let fat = setup_chain_test_fat();
        let chain: Vec<_> = fat.get_cluster_chain(Cluster(11)).collect();
        assert_eq!(chain.len(), 2);
        assert!(
            chain[1].is_err(),
            "Should fail when chain encounters a free cluster"
        );
        assert!(matches!(
            chain[1],
            Err(KernelError::Io(IoError::MetadataCorruption))
        ));
    }

    #[test]
    fn test_chain_points_out_of_bounds() {
        let fat = setup_chain_test_fat();
        let result: Vec<_> = fat.get_cluster_chain(Cluster(16)).collect();
        dbg!(&result);
        assert_eq!(result.len(), 2);

        assert!(
            result[1].is_err(),
            "Should fail when chain points to an out-of-bounds cluster"
        );
        assert!(matches!(
            result[1],
            Err(KernelError::Io(IoError::OutOfBounds))
        ));
    }

    #[test]
    fn test_chain_starts_out_of_bounds() {
        let fat = setup_chain_test_fat();
        // Start with a cluster number that is larger than the FAT itself.
        let chain: Vec<_> = fat.get_cluster_chain(Cluster(100)).collect();
        assert!(
            chain[0].is_err(),
            "Should fail when the starting cluster is out-of-bounds"
        );
        assert!(matches!(
            chain[0],
            Err(KernelError::Io(IoError::OutOfBounds))
        ));
    }

    #[tokio::test]
    async fn rejects_corrupted_bpb_huge_fat_size() {
        let mut img = vec![0u8; 512 * 4];
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1; // sectors_per_cluster
        img[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved_sector_count
        img[16] = 1; // num_fats
        img[32..36].copy_from_slice(&4u32.to_le_bytes()); // total_sectors_32
        img[36..40].copy_from_slice(&0xFF00_0001u32.to_le_bytes()); // corrupted huge fat_size_32
        img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster
        let dev =
            BlockBuffer::<elysia_core::test::MockCpuOps>::new(Box::new(MemBlkDevice { data: img }));
        assert!(
            crate::Fat32Filesystem::<elysia_core::test::MockCpuOps>::new(dev, 1)
                .await
                .is_err()
        );
    }

    #[test]
    fn test_chain_cycle_terminates_with_error() {
        let fat = setup_chain_test_fat();
        // Fixture chain 13 -> 14 -> 15 -> 13 must terminate with MetadataCorruption (CWE-835).
        let chain: Vec<_> = fat.get_cluster_chain(Cluster(13)).collect();
        assert!(chain.len() <= fat.data.len());
        assert!(matches!(
            chain.last(),
            Some(Err(KernelError::Io(IoError::MetadataCorruption)))
        ));

        // Self-loop cluster 2 -> 2 must also terminate immediately.
        let self_loop = Fat {
            data: vec![
                FatEntry::Free,
                FatEntry::Reserved,
                FatEntry::NextCluster(Cluster(2)),
            ],
        };
        let loop_chain: Vec<_> = self_loop.get_cluster_chain(Cluster(2)).collect();
        assert!(loop_chain.len() <= self_loop.data.len());
        assert!(matches!(
            loop_chain.last(),
            Some(Err(KernelError::Io(IoError::MetadataCorruption)))
        ));
    }

    #[test]
    fn test_alloc_clusters_batches_and_rolls_back_on_nospace() {
        let mut fat = Fat {
            data: vec![
                FatEntry::Reserved,
                FatEntry::Reserved,
                FatEntry::Eoc,
                FatEntry::Free,
                FatEntry::Free,
                FatEntry::Free,
            ],
        };
        assert!(fat.alloc_clusters(4, 6, 2).is_err());
        assert_eq!(fat.count_free(6), 3);

        let batch = fat.alloc_clusters(2, 6, 2).expect("alloc 2");
        assert_eq!(batch, vec![Cluster(3), Cluster(4)]);
        assert_eq!(fat.data[3], FatEntry::NextCluster(Cluster(4)));
        assert_eq!(fat.data[4], FatEntry::Eoc);
        assert_eq!(fat.count_free(6), 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fat16_entry_classification_total() {
        let raw: u16 = kani::any();
        match FatEntry::from(raw) {
            FatEntry::Free => assert!(raw == 0x0000),
            FatEntry::Reserved => assert!(raw == 0x0001),
            FatEntry::NextCluster(c) => {
                assert!(raw >= 0x0002 && raw <= 0xFFF6 && c.0 == raw as u32);
            }
            FatEntry::Bad => assert!(raw == 0xFFF7),
            FatEntry::Eoc => assert!(raw >= 0xFFF8),
        }
    }
}
